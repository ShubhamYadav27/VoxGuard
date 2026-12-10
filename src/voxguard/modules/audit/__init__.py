"""Audit orchestration, hash-chained events, and Celery task worker services."""

from voxguard.modules.audit.events import (
    GENESIS_EVENT_HASH,
    append_processing_event_async,
    append_processing_event_sync,
    compute_event_hash,
    verify_audit_chain_sync,
)
from voxguard.modules.audit.worker_service import (
    AuditExecutionOutcome,
    LeaseAcquisitionResult,
    PermanentAuditError,
    acquire_deterministic_lease_sync,
    dispatch_due_outbox_jobs_sync,
    execute_deterministic_audit_sync,
    record_retry_or_terminal_failure_sync,
    recover_abandoned_audit_runs_sync,
)

__all__ = [
    "AuditExecutionOutcome",
    "GENESIS_EVENT_HASH",
    "LeaseAcquisitionResult",
    "PermanentAuditError",
    "acquire_deterministic_lease_sync",
    "append_processing_event_async",
    "append_processing_event_sync",
    "compute_event_hash",
    "dispatch_due_outbox_jobs_sync",
    "execute_deterministic_audit_sync",
    "record_retry_or_terminal_failure_sync",
    "recover_abandoned_audit_runs_sync",
    "verify_audit_chain_sync",
]
