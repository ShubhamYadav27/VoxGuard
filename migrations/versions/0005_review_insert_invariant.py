"""Reject PENDING/CLAIMED human_reviews on an already RESOLVED audit_run.

Revision ID: 0005_review_insert_invariant
Revises: 0004_invariant_refinements
Create Date: 2026-12-03
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0005_review_insert_invariant"
down_revision: str | Sequence[str] | None = "0004_invariant_refinements"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_check_review_audit_event()
        RETURNS TRIGGER AS $$
        DECLARE
            v_curr human_reviews%ROWTYPE;
            v_run_status TEXT;
            v_has_event BOOLEAN;
        BEGIN
            -- Read final end-of-transaction row state so multi-step transitions
            -- (e.g. PENDING -> CLAIMED -> RESOLVED within one tx) are evaluated accurately.
            SELECT * INTO v_curr FROM human_reviews WHERE id = NEW.id;
            IF NOT FOUND THEN
                RETURN NULL;
            END IF;

            SELECT ar.review_status
            INTO v_run_status
            FROM audit_runs ar
            WHERE ar.id = v_curr.audit_run_id;

            IF v_curr.status IN ('PENDING', 'CLAIMED') THEN
                IF v_run_status = 'RESOLVED' THEN
                    RAISE EXCEPTION
                        'Cannot attach % human_review % to already RESOLVED audit_run %',
                        v_curr.status, v_curr.id, v_curr.audit_run_id;
                END IF;
            ELSIF v_curr.status = 'RESOLVED' THEN
                IF v_curr.decision IS NULL
                   OR v_curr.reviewer_id IS NULL
                   OR v_curr.resolved_at IS NULL THEN
                    RAISE EXCEPTION
                        'Resolved human_review % requires decision, reviewer_id, and resolved_at',
                        v_curr.id;
                END IF;

                IF v_run_status IS DISTINCT FROM 'RESOLVED' THEN
                    RAISE EXCEPTION
                        'Resolved human_review % requires audit_run % review_status = RESOLVED',
                        v_curr.id, v_curr.audit_run_id;
                END IF;

                SELECT EXISTS (
                    SELECT 1 FROM processing_events pe
                    WHERE pe.audit_run_id = v_curr.audit_run_id
                      AND pe.event_type = 'REVIEW_RESOLVED'
                      AND pe.actor_type = 'REVIEWER'
                      AND pe.actor_id = v_curr.reviewer_id
                ) INTO v_has_event;

                IF NOT v_has_event THEN
                    RAISE EXCEPTION
                        'Resolved human_review % requires REVIEW_RESOLVED event by reviewer %',
                        v_curr.id, v_curr.reviewer_id;
                END IF;
            END IF;

            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
        """
    )


def downgrade() -> None:
    # Restore 0004 function definition cleanly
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
