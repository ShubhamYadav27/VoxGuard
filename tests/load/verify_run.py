"""Post-phase async worker drain, latency percentile, DB integrity, and RLS verifier."""

from __future__ import annotations

import argparse
import json
import math
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker
from tests.load.setup_tenants import DEFAULT_CREDS_PATH, resolve_bench_db_urls

from voxguard.core.db import set_tenant_context_sync


def _percentile(sorted_vals: list[float], pct: float) -> float | None:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(sorted_vals[lo], 3)
    frac = idx - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 3)


def verify_phase_and_drain(
    *,
    run_tag: str,
    phase_tag: str,
    creds_path: Path = DEFAULT_CREDS_PATH,
    base_url: str = "http://127.0.0.1:8000",
    max_drain_seconds: float = 90.0,
    sample_audit_runs: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Wait for worker backlog drain for a phase and verify DB invariants and RLS."""
    mig_url, app_url = resolve_bench_db_urls()
    admin_engine: Engine = create_engine(mig_url, pool_pre_ping=True, future=True)
    app_engine: Engine = create_engine(app_url, pool_pre_ping=True, future=True)
    admin_factory = sessionmaker(bind=admin_engine, expire_on_commit=False)
    app_factory = sessionmaker(bind=app_engine, expire_on_commit=False)

    prefix_like = f"vg-load-{run_tag}-{phase_tag}-%"
    terminal_statuses = ("COMPLETED", "PARTIALLY_VERIFIED", "REVIEW_REQUIRED", "FAILED")

    drain_t0 = time.monotonic()
    timeline: list[dict[str, Any]] = []
    drained = False
    max_observed_backlog = 0

    try:
        while True:
            elapsed = time.monotonic() - drain_t0
            with admin_factory() as session:
                rows = session.execute(
                    text(
                        """
                        SELECT ar.status, COUNT(*) AS cnt
                        FROM audit_runs ar
                        JOIN conversations c
                          ON c.tenant_id = ar.tenant_id AND c.id = ar.conversation_id
                        WHERE c.external_call_id LIKE :prefix
                        GROUP BY ar.status
                        """
                    ),
                    {"prefix": prefix_like},
                ).all()
                counts = {str(r[0]): int(r[1]) for r in rows}

            pending = (
                counts.get("QUEUED", 0)
                + counts.get("RUNNING", 0)
                + counts.get("SEMANTIC_QUEUED", 0)
            )
            max_observed_backlog = max(max_observed_backlog, pending)
            settled = sum(counts.get(s, 0) for s in terminal_statuses)
            timeline.append(
                {
                    "elapsed_s": round(elapsed, 2),
                    "pending": pending,
                    "settled": settled,
                    "counts": counts,
                }
            )
            if pending == 0 and settled > 0:
                drained = True
                break
            if elapsed >= max_drain_seconds:
                break
            time.sleep(0.5)

        drain_duration_s = round(time.monotonic() - drain_t0, 3)

        with admin_factory() as session:
            summary_row = session.execute(
                text(
                    """
                    SELECT
                        COUNT(DISTINCT c.id) AS conv_count,
                        COUNT(DISTINCT tr.id) AS rev_count,
                        COUNT(ar.id) AS run_count,
                        MIN(ar.created_at) AS first_created,
                        MAX(ar.completed_at) AS last_completed
                    FROM conversations c
                    JOIN transcript_revisions tr
                      ON tr.tenant_id = c.tenant_id AND tr.conversation_id = c.id
                    JOIN audit_runs ar
                      ON ar.tenant_id = c.tenant_id AND ar.transcript_revision_id = tr.id
                    WHERE c.external_call_id LIKE :prefix
                    """
                ),
                {"prefix": prefix_like},
            ).one()

            dup_count = int(
                session.execute(
                    text(
                        """
                        SELECT COUNT(*) FROM (
                            SELECT ar.tenant_id, ar.transcript_revision_id
                            FROM audit_runs ar
                            JOIN conversations c
                              ON c.tenant_id = ar.tenant_id AND c.id = ar.conversation_id
                            WHERE c.external_call_id LIKE :prefix
                            GROUP BY ar.tenant_id, ar.transcript_revision_id
                            HAVING COUNT(*) > 1
                        ) d
                        """
                    ),
                    {"prefix": prefix_like},
                ).scalar_one()
            )

            status_rows = session.execute(
                text(
                    """
                    SELECT ar.status, ar.verification_scope, ar.semantic_status, COUNT(*)
                    FROM audit_runs ar
                    JOIN conversations c
                      ON c.tenant_id = ar.tenant_id AND c.id = ar.conversation_id
                    WHERE c.external_call_id LIKE :prefix
                    GROUP BY ar.status, ar.verification_scope, ar.semantic_status
                    """
                ),
                {"prefix": prefix_like},
            ).all()

            outbox_rows = session.execute(
                text(
                    """
                    SELECT ao.status, COUNT(*)
                    FROM audit_outbox ao
                    JOIN audit_runs ar
                      ON ar.tenant_id = ao.tenant_id AND ar.id = ao.audit_run_id
                    JOIN conversations c
                      ON c.tenant_id = ar.tenant_id AND c.id = ar.conversation_id
                    WHERE c.external_call_id LIKE :prefix
                    GROUP BY ao.status
                    """
                ),
                {"prefix": prefix_like},
            ).all()

            timing_rows = session.execute(
                text(
                    """
                    SELECT
                        EXTRACT(EPOCH FROM (ar.started_at - ar.created_at)) * 1000.0
                            AS queue_wait_ms,
                        EXTRACT(EPOCH FROM (ar.completed_at - ar.started_at)) * 1000.0
                            AS exec_ms,
                        EXTRACT(EPOCH FROM (ar.completed_at - ar.created_at)) * 1000.0
                            AS e2e_ms
                    FROM audit_runs ar
                    JOIN conversations c
                      ON c.tenant_id = ar.tenant_id AND c.id = ar.conversation_id
                    WHERE c.external_call_id LIKE :prefix
                      AND ar.started_at IS NOT NULL
                      AND ar.completed_at IS NOT NULL
                    """
                ),
                {"prefix": prefix_like},
            ).all()

            pg_conn_rows = session.execute(
                text(
                    """
                    SELECT COALESCE(state, 'background'), COUNT(*)
                    FROM pg_stat_activity
                    WHERE datname = current_database()
                    GROUP BY COALESCE(state, 'background')
                    """
                )
            ).all()

        queue_waits = sorted(max(0.0, float(r[0])) for r in timing_rows)
        exec_ms_list = sorted(max(0.0, float(r[1])) for r in timing_rows)
        e2e_ms_list = sorted(max(0.0, float(r[2])) for r in timing_rows)

        first_created = summary_row[3]
        last_completed = summary_row[4]
        settled_total = len(e2e_ms_list)
        if first_created is not None and last_completed is not None:
            completion_window_s = max(0.001, (last_completed - first_created).total_seconds())
            completed_rps = round(settled_total / completion_window_s, 3)
        else:
            completion_window_s = None
            completed_rps = None

        # Cross-tenant RLS verification (HTTP 404 + voxguard_app SQL RLS = 0)
        creds = json.loads(creds_path.read_text(encoding="utf-8"))["tenants"]
        alpha = next(t for t in creds if t["slug"] == "load-bench-alpha")
        beta = next(t for t in creds if t["slug"] == "load-bench-beta")
        beta_uid = uuid.UUID(beta["tenant_id"])

        with app_factory() as app_sess, app_sess.begin():
            set_tenant_context_sync(app_sess, beta_uid)
            cross_rows_visible = int(
                app_sess.execute(
                    text(
                        "SELECT COUNT(*) FROM conversations "
                        "WHERE external_call_id LIKE :alpha_prefix"
                    ),
                    {"alpha_prefix": f"vg-load-{run_tag}-{phase_tag}-load-bench-alpha-%"},
                ).scalar_one()
            )
            beta_own_rows = int(
                app_sess.execute(
                    text(
                        "SELECT COUNT(*) FROM conversations "
                        "WHERE external_call_id LIKE :beta_prefix"
                    ),
                    {"beta_prefix": f"vg-load-{run_tag}-{phase_tag}-load-bench-beta-%"},
                ).scalar_one()
            )

        http_cross_tenant_status: int | None = None
        alpha_sample_id = (sample_audit_runs or {}).get("load-bench-alpha")
        if alpha_sample_id:
            with httpx.Client(base_url=base_url, timeout=10.0) as client:
                r = client.get(
                    f"/api/v1/audits/{alpha_sample_id}",
                    headers={"X-API-Key": beta["read_api_key"]},
                )
                http_cross_tenant_status = r.status_code

        rls_ok = cross_rows_visible == 0 and (
            http_cross_tenant_status is None or http_cross_tenant_status == 404
        )
        assert alpha["tenant_id"] != beta["tenant_id"]

        return {
            "run_tag": run_tag,
            "phase_tag": phase_tag,
            "drained": drained,
            "drain_poll_seconds": drain_duration_s,
            "max_observed_pending_backlog": max_observed_backlog,
            "conversations_persisted": int(summary_row[0]),
            "revisions_persisted": int(summary_row[1]),
            "audit_runs_persisted": int(summary_row[2]),
            "duplicate_audit_runs": dup_count,
            "settled_audits_count": settled_total,
            "completion_window_seconds": (
                round(completion_window_s, 3) if completion_window_s is not None else None
            ),
            "completed_audit_throughput_rps": completed_rps,
            "status_breakdown": [
                {
                    "status": str(r[0]),
                    "verification_scope": str(r[1]),
                    "semantic_status": str(r[2]),
                    "count": int(r[3]),
                }
                for r in status_rows
            ],
            "outbox_counts": {str(r[0]): int(r[1]) for r in outbox_rows},
            "queue_wait_ms": {
                "p50": _percentile(queue_waits, 50.0),
                "p95": _percentile(queue_waits, 95.0),
                "p99": _percentile(queue_waits, 99.0),
                "max": round(queue_waits[-1], 3) if queue_waits else None,
            },
            "worker_exec_ms": {
                "p50": _percentile(exec_ms_list, 50.0),
                "p95": _percentile(exec_ms_list, 95.0),
                "p99": _percentile(exec_ms_list, 99.0),
                "max": round(exec_ms_list[-1], 3) if exec_ms_list else None,
            },
            "e2e_completion_ms": {
                "p50": _percentile(e2e_ms_list, 50.0),
                "p95": _percentile(e2e_ms_list, 95.0),
                "p99": _percentile(e2e_ms_list, 99.0),
                "max": round(e2e_ms_list[-1], 3) if e2e_ms_list else None,
            },
            "rls_isolation": {
                "passed": rls_ok,
                "db_cross_tenant_rows_visible": cross_rows_visible,
                "db_beta_own_rows_visible": beta_own_rows,
                "http_cross_tenant_get_status": http_cross_tenant_status,
            },
            "pg_connections_by_state": {str(r[0]): int(r[1]) for r in pg_conn_rows},
            "backlog_timeline_samples": len(timeline),
        }
    finally:
        admin_engine.dispose()
        app_engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Wait for Celery backlog drain and verify DB/RLS invariants for a phase.",
    )
    parser.add_argument("--run-tag", required=True)
    parser.add_argument("--phase-tag", required=True)
    parser.add_argument("--creds-file", default=str(DEFAULT_CREDS_PATH))
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--max-drain-seconds", type=float, default=90.0)
    args = parser.parse_args(argv)
    report = verify_phase_and_drain(
        run_tag=args.run_tag,
        phase_tag=args.phase_tag,
        creds_path=Path(args.creds_file),
        base_url=args.base_url,
        max_drain_seconds=args.max_drain_seconds,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["drained"] and report["rls_isolation"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
