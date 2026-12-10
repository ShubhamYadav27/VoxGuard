"""Least-privilege app grants, state-machine triggers, and cross-table critical invariants.

Revision ID: 0003_state_machine_hardening
Revises: 0002_rls_and_roles
Create Date: 2026-12-03
"""

import re
from collections.abc import Sequence

from alembic import op

from voxguard.core.config import get_settings

revision: str = "0003_state_machine_hardening"
down_revision: str | Sequence[str] | None = "0002_rls_and_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ALL_APP_TABLES: tuple[str, ...] = (
    "tenants",
    "agents",
    "conversations",
    "transcript_revisions",
    "policies",
    "policy_versions",
    "audit_runs",
    "violations",
    "evidence_segments",
    "human_reviews",
    "processing_events",
    "idempotency_records",
)

IMMUTABLE_TABLES: tuple[str, ...] = (
    "transcript_revisions",
    "violations",
    "evidence_segments",
    "processing_events",
    "idempotency_records",
)

UPDATABLE_TABLES: tuple[str, ...] = (
    "tenants",
    "agents",
    "conversations",
    "policies",
    "policy_versions",
    "audit_runs",
    "human_reviews",
)


def _validated_role_name() -> str:
    role = get_settings().voxguard_app_db_user
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise ValueError(f"Invalid VOXGUARD_APP_DB_USER identifier: {role!r}")
    return role


def upgrade() -> None:
    app_role = _validated_role_name()

    # -----------------------------------------------------------------------
    # 1. Least-privilege grants for voxguard_app
    #    - Zero DELETE on all 12 tables
    #    - SELECT, INSERT only on immutable/append-only tables
    #    - SELECT, INSERT, UPDATE only on lifecycle-mutable tables
    # -----------------------------------------------------------------------
    for table in ALL_APP_TABLES:
        op.execute(f"REVOKE ALL ON TABLE {table} FROM {app_role};")

    for table in IMMUTABLE_TABLES:
        op.execute(f"GRANT SELECT, INSERT ON TABLE {table} TO {app_role};")

    for table in UPDATABLE_TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE {table} TO {app_role};")

    # -----------------------------------------------------------------------
    # 2. Tighten audit_runs critical review CHECK constraint
    # -----------------------------------------------------------------------
    op.execute(
        "ALTER TABLE audit_runs DROP CONSTRAINT ck_audit_runs_audit_runs_critical_requires_review;"
    )
    op.create_check_constraint(
        "audit_runs_critical_requires_review",
        "audit_runs",
        "overall_severity != 'CRITICAL' "
        "OR (status = 'REVIEW_REQUIRED' AND review_status IN ('PENDING_REVIEW', 'IN_REVIEW')) "
        "OR (status IN ('COMPLETED', 'PARTIALLY_VERIFIED') AND review_status = 'RESOLVED') "
        "OR status IN ('FAILED', 'SUPERSEDED')",
    )

    # -----------------------------------------------------------------------
    # 3. Monotonic state-machine transition triggers (audit_runs & human_reviews)
    # -----------------------------------------------------------------------
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_enforce_audit_run_transitions()
        RETURNS TRIGGER AS $$
        BEGIN
            IF NEW.status = OLD.status THEN
                RETURN NEW;
            END IF;

            IF OLD.status IN ('COMPLETED', 'PARTIALLY_VERIFIED', 'FAILED', 'SUPERSEDED') THEN
                RAISE EXCEPTION
                    'Invalid audit_runs terminal state regression: % -> % (use new attempt_group)',
                    OLD.status, NEW.status;
            END IF;

            IF OLD.status = 'QUEUED'
               AND NEW.status IN ('RUNNING', 'FAILED', 'SUPERSEDED') THEN
                RETURN NEW;
            ELSIF OLD.status = 'RUNNING'
               AND NEW.status IN (
                   'SEMANTIC_QUEUED', 'COMPLETED', 'PARTIALLY_VERIFIED',
                   'REVIEW_REQUIRED', 'FAILED', 'SUPERSEDED'
               ) THEN
                RETURN NEW;
            ELSIF OLD.status = 'SEMANTIC_QUEUED'
               AND NEW.status IN ('RUNNING', 'FAILED', 'SUPERSEDED') THEN
                RETURN NEW;
            ELSIF OLD.status = 'REVIEW_REQUIRED'
               AND NEW.status IN ('COMPLETED', 'PARTIALLY_VERIFIED', 'SUPERSEDED') THEN
                IF NEW.status IN ('COMPLETED', 'PARTIALLY_VERIFIED')
                   AND NEW.review_status != 'RESOLVED' THEN
                    RAISE EXCEPTION
                        'Transitioning REVIEW_REQUIRED -> % requires review_status = RESOLVED',
                        NEW.status;
                END IF;
                RETURN NEW;
            END IF;

            RAISE EXCEPTION
                'Invalid audit_runs state transition: % -> %',
                OLD.status, NEW.status;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_runs_transitions
        BEFORE UPDATE ON audit_runs
        FOR EACH ROW
        EXECUTE FUNCTION voxguard_enforce_audit_run_transitions();
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_enforce_human_review_transitions()
        RETURNS TRIGGER AS $$
        BEGIN
            IF OLD.status = 'RESOLVED' THEN
                IF NEW.status != 'RESOLVED'
                   OR NEW.decision IS DISTINCT FROM OLD.decision
                   OR NEW.reviewer_id IS DISTINCT FROM OLD.reviewer_id
                   OR NEW.resolved_at IS DISTINCT FROM OLD.resolved_at THEN
                    RAISE EXCEPTION
                        'Resolved human_review % is immutable (% -> % rejected)',
                        OLD.id, OLD.status, NEW.status;
                END IF;
                RETURN NEW;
            END IF;

            IF NEW.status = OLD.status THEN
                RETURN NEW;
            END IF;

            IF OLD.status = 'PENDING'
               AND NEW.status IN ('CLAIMED', 'RESOLVED', 'EXPIRED') THEN
                RETURN NEW;
            ELSIF OLD.status = 'CLAIMED'
               AND NEW.status IN ('PENDING', 'RESOLVED', 'EXPIRED') THEN
                RETURN NEW;
            ELSIF OLD.status = 'EXPIRED'
               AND NEW.status IN ('PENDING', 'CLAIMED', 'RESOLVED') THEN
                RETURN NEW;
            END IF;

            RAISE EXCEPTION
                'Invalid human_reviews state transition: % -> %',
                OLD.status, NEW.status;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_human_reviews_transitions
        BEFORE UPDATE ON human_reviews
        FOR EACH ROW
        EXECUTE FUNCTION voxguard_enforce_human_review_transitions();
        """
    )

    # -----------------------------------------------------------------------
    # 4. Deferred cross-table invariants (enforced atomically at COMMIT)
    #    - Any CRITICAL violation forces audit_runs.overall_severity = 'CRITICAL',
    #      violation_count >= 1, is_safe_verified = FALSE, and non-suppressed review state.
    #    - Resolving a human_review or setting audit_runs.review_status = 'RESOLVED'
    #      requires a persisted REVIEW_RESOLVED processing_event + RESOLVED review row.
    # -----------------------------------------------------------------------
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_check_audit_run_invariants()
        RETURNS TRIGGER AS $$
        DECLARE
            v_run audit_runs%ROWTYPE;
            v_has_critical BOOLEAN;
            v_viol_count INT;
            v_has_resolved_review BOOLEAN;
            v_has_resolved_event BOOLEAN;
            v_run_id UUID;
        BEGIN
            IF TG_TABLE_NAME = 'audit_runs' THEN
                v_run_id := NEW.id;
            ELSE
                v_run_id := NEW.audit_run_id;
            END IF;

            SELECT * INTO v_run FROM audit_runs WHERE id = v_run_id;
            IF NOT FOUND THEN
                RETURN NULL;
            END IF;

            SELECT
                COALESCE(BOOL_OR(severity = 'CRITICAL'), FALSE),
                COUNT(*)
            INTO v_has_critical, v_viol_count
            FROM violations
            WHERE audit_run_id = v_run_id;

            IF v_has_critical THEN
                IF v_run.overall_severity != 'CRITICAL' THEN
                    RAISE EXCEPTION
                        'Critical violation on audit_run % cannot be suppressed (severity=%)',
                        v_run_id, v_run.overall_severity;
                END IF;
                IF v_run.violation_count < v_viol_count THEN
                    RAISE EXCEPTION
                        'audit_run % violation_count (%) < persisted violations (%)',
                        v_run_id, v_run.violation_count, v_viol_count;
                END IF;
                IF v_run.is_safe_verified THEN
                    RAISE EXCEPTION
                        'audit_run % with critical violation cannot be marked safe',
                        v_run_id;
                END IF;
            END IF;

            IF v_run.review_status = 'RESOLVED' THEN
                SELECT EXISTS (
                    SELECT 1 FROM human_reviews hr
                    WHERE hr.audit_run_id = v_run_id
                      AND hr.status = 'RESOLVED'
                      AND hr.decision IS NOT NULL
                      AND hr.reviewer_id IS NOT NULL
                      AND hr.resolved_at IS NOT NULL
                ) INTO v_has_resolved_review;

                IF NOT v_has_resolved_review THEN
                    RAISE EXCEPTION
                        'audit_run % review_status=RESOLVED requires a RESOLVED human_review',
                        v_run_id;
                END IF;

                SELECT EXISTS (
                    SELECT 1 FROM processing_events pe
                    WHERE pe.audit_run_id = v_run_id
                      AND pe.event_type = 'REVIEW_RESOLVED'
                      AND pe.actor_type = 'REVIEWER'
                ) INTO v_has_resolved_event;

                IF NOT v_has_resolved_event THEN
                    RAISE EXCEPTION
                        'audit_run % review_status=RESOLVED requires REVIEW_RESOLVED audit event',
                        v_run_id;
                END IF;
            END IF;

            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_check_review_audit_event()
        RETURNS TRIGGER AS $$
        DECLARE
            v_has_event BOOLEAN;
        BEGIN
            IF NEW.status = 'RESOLVED' THEN
                SELECT EXISTS (
                    SELECT 1 FROM processing_events pe
                    WHERE pe.audit_run_id = NEW.audit_run_id
                      AND pe.event_type = 'REVIEW_RESOLVED'
                      AND pe.actor_type = 'REVIEWER'
                      AND pe.actor_id = NEW.reviewer_id
                ) INTO v_has_event;

                IF NOT v_has_event THEN
                    RAISE EXCEPTION
                        'Resolved human_review % requires REVIEW_RESOLVED event by reviewer %',
                        NEW.id, NEW.reviewer_id;
                END IF;
            END IF;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_audit_run_invariants_on_run
        AFTER INSERT OR UPDATE ON audit_runs
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION voxguard_check_audit_run_invariants();
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_audit_run_invariants_on_violation
        AFTER INSERT OR UPDATE ON violations
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION voxguard_check_audit_run_invariants();
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_human_review_resolved_event
        AFTER INSERT OR UPDATE ON human_reviews
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION voxguard_check_review_audit_event();
        """
    )


def downgrade() -> None:
    app_role = _validated_role_name()

    op.execute("DROP TRIGGER IF EXISTS trg_human_review_resolved_event ON human_reviews;")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_run_invariants_on_violation ON violations;")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_run_invariants_on_run ON audit_runs;")
    op.execute("DROP FUNCTION IF EXISTS voxguard_check_review_audit_event();")
    op.execute("DROP FUNCTION IF EXISTS voxguard_check_audit_run_invariants();")

    op.execute("DROP TRIGGER IF EXISTS trg_human_reviews_transitions ON human_reviews;")
    op.execute("DROP FUNCTION IF EXISTS voxguard_enforce_human_review_transitions();")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_runs_transitions ON audit_runs;")
    op.execute("DROP FUNCTION IF EXISTS voxguard_enforce_audit_run_transitions();")

    op.execute(
        "ALTER TABLE audit_runs DROP CONSTRAINT ck_audit_runs_audit_runs_critical_requires_review;"
    )
    op.create_check_constraint(
        "audit_runs_critical_requires_review",
        "audit_runs",
        "overall_severity != 'CRITICAL' OR "
        "status IN ('REVIEW_REQUIRED', 'FAILED', 'SUPERSEDED') OR "
        "review_status = 'RESOLVED'",
    )

    # Restore 0002 grants cleanly so 0002 -> 0001 downgrade remains exact
    for table in ALL_APP_TABLES:
        op.execute(f"REVOKE ALL ON TABLE {table} FROM {app_role};")
        if table == "processing_events":
            op.execute(f"GRANT SELECT, INSERT ON TABLE processing_events TO {app_role};")
        else:
            op.execute(
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO {app_role};"
            )
