"""Refine cross-table review/audit consistency and exact violation_count invariants.

Revision ID: 0004_invariant_refinements
Revises: 0003_state_machine_hardening
Create Date: 2026-12-03
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0004_invariant_refinements"
down_revision: str | Sequence[str] | None = "0003_state_machine_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Enforce exact violation_count = COUNT(violations.id), critical review requirement,
    #    and bidirectional audit_runs <-> human_reviews <-> processing_events consistency.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_check_audit_run_invariants()
        RETURNS TRIGGER AS $$
        DECLARE
            v_run audit_runs%ROWTYPE;
            v_has_critical BOOLEAN;
            v_viol_count INT;
            v_has_valid_resolved_pair BOOLEAN;
            v_has_unresolved_reviews BOOLEAN;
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

            IF v_run.violation_count != v_viol_count THEN
                RAISE EXCEPTION
                    'audit_run % violation_count (%) must equal persisted violations (%)',
                    v_run_id, v_run.violation_count, v_viol_count;
            END IF;

            IF v_has_critical THEN
                IF v_run.overall_severity != 'CRITICAL' THEN
                    RAISE EXCEPTION
                        'Critical violation on audit_run % cannot be suppressed (severity=%)',
                        v_run_id, v_run.overall_severity;
                END IF;
                IF v_run.is_safe_verified THEN
                    RAISE EXCEPTION
                        'audit_run % with critical violation cannot be marked safe',
                        v_run_id;
                END IF;
                IF v_run.status NOT IN ('FAILED', 'SUPERSEDED')
                   AND v_run.review_status NOT IN ('PENDING_REVIEW', 'IN_REVIEW', 'RESOLVED') THEN
                    RAISE EXCEPTION
                        'audit_run % with critical violation requires review (review_status=%)',
                        v_run_id, v_run.review_status;
                END IF;
            END IF;

            IF v_run.review_status = 'RESOLVED' THEN
                SELECT EXISTS (
                    SELECT 1
                    FROM human_reviews hr
                    JOIN processing_events pe
                      ON pe.audit_run_id = hr.audit_run_id
                    WHERE hr.audit_run_id = v_run_id
                      AND hr.status = 'RESOLVED'
                      AND hr.decision IS NOT NULL
                      AND hr.reviewer_id IS NOT NULL
                      AND hr.resolved_at IS NOT NULL
                      AND pe.event_type = 'REVIEW_RESOLVED'
                      AND pe.actor_type = 'REVIEWER'
                      AND pe.actor_id = hr.reviewer_id
                ) INTO v_has_valid_resolved_pair;

                IF NOT v_has_valid_resolved_pair THEN
                    RAISE EXCEPTION
                        'audit_run % RESOLVED requires resolved review and REVIEW_RESOLVED event',
                        v_run_id;
                END IF;

                SELECT EXISTS (
                    SELECT 1
                    FROM human_reviews hr
                    WHERE hr.audit_run_id = v_run_id
                      AND hr.status IN ('PENDING', 'CLAIMED')
                ) INTO v_has_unresolved_reviews;

                IF v_has_unresolved_reviews THEN
                    RAISE EXCEPTION
                        'audit_run % cannot be RESOLVED while PENDING/CLAIMED reviews remain',
                        v_run_id;
                END IF;
            END IF;

            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    # 2. Enforce that a RESOLVED human_review requires audit_runs.review_status = 'RESOLVED'
    #    AND a matching REVIEW_RESOLVED processing_event by that exact reviewer_id.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_check_review_audit_event()
        RETURNS TRIGGER AS $$
        DECLARE
            v_run_resolved BOOLEAN;
            v_has_event BOOLEAN;
        BEGIN
            IF NEW.status = 'RESOLVED' THEN
                IF NEW.decision IS NULL OR NEW.reviewer_id IS NULL OR NEW.resolved_at IS NULL THEN
                    RAISE EXCEPTION
                        'Resolved human_review % requires decision, reviewer_id, and resolved_at',
                        NEW.id;
                END IF;

                SELECT EXISTS (
                    SELECT 1 FROM audit_runs ar
                    WHERE ar.id = NEW.audit_run_id
                      AND ar.review_status = 'RESOLVED'
                ) INTO v_run_resolved;

                IF NOT v_run_resolved THEN
                    RAISE EXCEPTION
                        'Resolved human_review % requires audit_run % review_status = RESOLVED',
                        NEW.id, NEW.audit_run_id;
                END IF;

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


def downgrade() -> None:
    # Restore 0003 trigger function definitions cleanly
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
