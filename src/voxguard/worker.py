"""Celery 5 worker tasks for VoxGuard asynchronous deterministic and semantic auditing."""

from __future__ import annotations

import socket
import uuid
from functools import lru_cache
from typing import Any

import structlog
from celery import Celery
from kombu.entity import Queue
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.config import get_settings
from voxguard.core.db import build_sync_engine, build_sync_session_factory
from voxguard.core.logging import configure_logging
from voxguard.modules.audit.worker_service import (
    PermanentAuditError,
    acquire_deterministic_lease_sync,
    acquire_semantic_lease_sync,
    dispatch_due_outbox_jobs_sync,
    execute_deterministic_audit_sync,
    execute_semantic_audit_sync,
    reclaim_expired_review_claims_sync,
    record_retry_or_terminal_failure_sync,
    recover_abandoned_audit_runs_sync,
)

logger = structlog.get_logger(__name__)
settings = get_settings()

celery_app = Celery(
    "voxguard",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_default_queue="audit.fast",
    task_queues=(
        Queue("audit.fast"),  # type: ignore[no-untyped-call]
        Queue("audit.llm"),  # type: ignore[no-untyped-call]
        Queue("audit.dlq"),  # type: ignore[no-untyped-call]
    ),
    beat_schedule={
        "reconcile-outbox-every-15s": {
            "task": "voxguard.audit.reconcile_outbox_and_leases",
            "schedule": 15.0,
        }
    },
)


@lru_cache(maxsize=1)
def get_worker_session_factory() -> sessionmaker[Session]:
    """Lazily initialize sync PostgreSQL engine/sessionmaker bound to voxguard_app."""
    configure_logging(settings.voxguard_log_level)
    engine = build_sync_engine(settings.database_sync_url)
    return build_sync_session_factory(engine)


def dispatch_deterministic_audit_task(tenant_id: uuid.UUID, audit_run_id: uuid.UUID) -> None:
    """Enqueue a deterministic audit job carrying only tenant + run UUIDs."""
    run_deterministic_audit.apply_async(
        args=[str(tenant_id), str(audit_run_id)],
        queue="audit.fast",
    )


def dispatch_semantic_audit_task(tenant_id: uuid.UUID, audit_run_id: uuid.UUID) -> None:
    """Enqueue a Stage 2 semantic + verifier audit job carrying only tenant + run UUIDs."""
    run_semantic_audit.apply_async(
        args=[str(tenant_id), str(audit_run_id)],
        queue="audit.llm",
    )


def _register_tasks(app: Celery) -> tuple[Any, Any, Any, Any, Any]:
    @app.task(name="voxguard.health.ping", queue="audit.fast")  # type: ignore[untyped-decorator]
    def health_ping() -> str:
        """Worker liveness task."""
        return "pong"

    @app.task(  # type: ignore[untyped-decorator]
        name="voxguard.audit.dlq_sink",
        queue="audit.dlq",
        ignore_result=True,
    )
    def record_dlq_job(payload: dict[str, Any]) -> dict[str, Any]:
        """Dead-letter queue sink logging sanitized terminal failure metadata."""
        logger.error(
            "audit_dlq_recorded",
            tenant_id=payload.get("tenant_id"),
            audit_run_id=payload.get("audit_run_id"),
            failure_code=payload.get("failure_code"),
        )
        return payload

    @app.task(  # type: ignore[untyped-decorator]
        name="voxguard.audit.deterministic",
        queue="audit.fast",
        bind=True,
        max_retries=3,
        ignore_result=True,
    )
    def run_deterministic_audit(
        self: Any,
        tenant_id: str,
        audit_run_id: str,
    ) -> dict[str, Any]:
        """Execute Stage 1 deterministic audit idempotently with bounded retries."""
        tenant_uuid = uuid.UUID(tenant_id)
        run_uuid = uuid.UUID(audit_run_id)
        worker_id = f"{socket.gethostname()}:{getattr(self.request, 'id', None) or 'local'}"
        session_factory = get_worker_session_factory()

        lease = acquire_deterministic_lease_sync(
            session_factory,
            tenant_id=tenant_uuid,
            audit_run_id=run_uuid,
            worker_id=worker_id,
        )
        if not lease.acquired:
            return {
                "audit_run_id": audit_run_id,
                "executed": False,
                "reason": lease.reason,
                "status": lease.current_status,
            }

        try:
            outcome = execute_deterministic_audit_sync(
                session_factory,
                tenant_id=tenant_uuid,
                audit_run_id=run_uuid,
                worker_id=worker_id,
                settings=settings,
                semantic_dispatcher=dispatch_semantic_audit_task,
            )
            return {
                "audit_run_id": str(outcome.audit_run_id),
                "executed": not outcome.idempotent_noop,
                "status": outcome.status,
                "overall_severity": outcome.overall_severity,
                "violation_count": outcome.violation_count,
            }
        except PermanentAuditError as exc:
            record_retry_or_terminal_failure_sync(
                session_factory,
                tenant_id=tenant_uuid,
                audit_run_id=run_uuid,
                worker_id=worker_id,
                failure_code=exc.failure_code,
                error_message=str(exc),
                current_retries=int(self.request.retries or 0),
                max_retries=int(self.max_retries or 3),
                permanent=True,
                stage="WORKER_FAST",
            )
            record_dlq_job.apply_async(
                args=[
                    {
                        "tenant_id": tenant_id,
                        "audit_run_id": audit_run_id,
                        "failure_code": exc.failure_code,
                    }
                ],
                queue="audit.dlq",
            )
            return {
                "audit_run_id": audit_run_id,
                "executed": False,
                "status": "FAILED",
                "failure_code": exc.failure_code,
            }
        except Exception as exc:
            current_retries = int(self.request.retries or 0)
            max_retries = int(self.max_retries or 3)
            should_retry = record_retry_or_terminal_failure_sync(
                session_factory,
                tenant_id=tenant_uuid,
                audit_run_id=run_uuid,
                worker_id=worker_id,
                failure_code="TRANSIENT_WORKER_ERROR",
                error_message=type(exc).__name__,
                current_retries=current_retries,
                max_retries=max_retries,
                permanent=False,
                stage="WORKER_FAST",
            )
            if should_retry:
                countdown = min(30, 2 * (2**current_retries))
                raise self.retry(exc=exc, countdown=countdown) from exc

            record_dlq_job.apply_async(
                args=[
                    {
                        "tenant_id": tenant_id,
                        "audit_run_id": audit_run_id,
                        "failure_code": "MAX_RETRIES_EXHAUSTED",
                    }
                ],
                queue="audit.dlq",
            )
            return {
                "audit_run_id": audit_run_id,
                "executed": False,
                "status": "FAILED",
                "failure_code": "MAX_RETRIES_EXHAUSTED",
            }

    @app.task(  # type: ignore[untyped-decorator]
        name="voxguard.audit.semantic",
        queue="audit.llm",
        bind=True,
        max_retries=2,
        ignore_result=True,
    )
    def run_semantic_audit(
        self: Any,
        tenant_id: str,
        audit_run_id: str,
    ) -> dict[str, Any]:
        """Execute Stage 2 semantic + independent verification audit idempotently."""
        tenant_uuid = uuid.UUID(tenant_id)
        run_uuid = uuid.UUID(audit_run_id)
        worker_id = f"{socket.gethostname()}:{getattr(self.request, 'id', None) or 'local'}"
        session_factory = get_worker_session_factory()

        lease = acquire_semantic_lease_sync(
            session_factory,
            tenant_id=tenant_uuid,
            audit_run_id=run_uuid,
            worker_id=worker_id,
        )
        if not lease.acquired:
            return {
                "audit_run_id": audit_run_id,
                "executed": False,
                "reason": lease.reason,
                "status": lease.current_status,
            }

        try:
            outcome = execute_semantic_audit_sync(
                session_factory,
                tenant_id=tenant_uuid,
                audit_run_id=run_uuid,
                worker_id=worker_id,
                settings=settings,
            )
            return {
                "audit_run_id": str(outcome.audit_run_id),
                "executed": not outcome.idempotent_noop,
                "status": outcome.status,
                "overall_severity": outcome.overall_severity,
                "violation_count": outcome.violation_count,
            }
        except PermanentAuditError as exc:
            record_retry_or_terminal_failure_sync(
                session_factory,
                tenant_id=tenant_uuid,
                audit_run_id=run_uuid,
                worker_id=worker_id,
                failure_code=exc.failure_code,
                error_message=str(exc),
                current_retries=int(self.request.retries or 0),
                max_retries=int(self.max_retries or 2),
                permanent=True,
                stage="WORKER_LLM",
            )
            record_dlq_job.apply_async(
                args=[
                    {
                        "tenant_id": tenant_id,
                        "audit_run_id": audit_run_id,
                        "failure_code": exc.failure_code,
                    }
                ],
                queue="audit.dlq",
            )
            return {
                "audit_run_id": audit_run_id,
                "executed": False,
                "status": "FAILED",
                "failure_code": exc.failure_code,
            }
        except Exception as exc:
            current_retries = int(self.request.retries or 0)
            max_retries = int(self.max_retries or 2)
            should_retry = record_retry_or_terminal_failure_sync(
                session_factory,
                tenant_id=tenant_uuid,
                audit_run_id=run_uuid,
                worker_id=worker_id,
                failure_code="TRANSIENT_LLM_WORKER_ERROR",
                error_message=type(exc).__name__,
                current_retries=current_retries,
                max_retries=max_retries,
                permanent=False,
                stage="WORKER_LLM",
            )
            if should_retry:
                countdown = min(45, 5 * (2**current_retries))
                raise self.retry(exc=exc, countdown=countdown) from exc

            record_dlq_job.apply_async(
                args=[
                    {
                        "tenant_id": tenant_id,
                        "audit_run_id": audit_run_id,
                        "failure_code": "MAX_RETRIES_EXHAUSTED",
                    }
                ],
                queue="audit.dlq",
            )
            return {
                "audit_run_id": audit_run_id,
                "executed": False,
                "status": "FAILED",
                "failure_code": "MAX_RETRIES_EXHAUSTED",
            }

    @app.task(  # type: ignore[untyped-decorator]
        name="voxguard.audit.reconcile_outbox_and_leases",
        queue="audit.fast",
    )
    def reconcile_outbox_and_leases() -> dict[str, int]:
        """Periodic outbox dispatcher, audit lease reaper, and review claim reaper."""
        session_factory = get_worker_session_factory()
        dispatched = dispatch_due_outbox_jobs_sync(
            session_factory,
            dispatcher=dispatch_deterministic_audit_task,
            semantic_dispatcher=dispatch_semantic_audit_task,
        )
        lease_stats = recover_abandoned_audit_runs_sync(
            session_factory,
            dispatcher=dispatch_deterministic_audit_task,
            semantic_dispatcher=dispatch_semantic_audit_task,
        )
        review_claims_reclaimed = reclaim_expired_review_claims_sync(session_factory)
        return {
            "outbox_dispatched": dispatched,
            "leases_recovered": lease_stats["recovered"],
            "leases_failed": lease_stats["failed"],
            "review_claims_reclaimed": review_claims_reclaimed,
        }

    return (
        health_ping,
        record_dlq_job,
        run_deterministic_audit,
        run_semantic_audit,
        reconcile_outbox_and_leases,
    )


(
    health_ping,
    record_dlq_job,
    run_deterministic_audit,
    run_semantic_audit,
    reconcile_outbox_and_leases,
) = _register_tasks(celery_app)
