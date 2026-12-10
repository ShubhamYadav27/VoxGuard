"""Phase 4 hardening: verifier traceability metadata and lease/review recovery helpers.

Revision ID: 0009_semantic_hardening
Revises: 0008_semantic_and_reviews
Create Date: 2026-12-04
"""

import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from voxguard.core.config import get_settings

revision: str = "0009_semantic_hardening"
down_revision: str | Sequence[str] | None = "0008_semantic_and_reviews"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _validated_role_name() -> str:
    role = get_settings().voxguard_app_db_user
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise ValueError(f"Invalid VOXGUARD_APP_DB_USER identifier: {role!r}")
    return role


def upgrade() -> None:
    app_role = _validated_role_name()

    op.add_column(
        "semantic_evaluations",
        sa.Column("verifier_model_version", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "semantic_evaluations",
        sa.Column(
            "verification_mode",
            sa.String(length=32),
            server_default=sa.text("'ON_CANDIDATE'"),
            nullable=False,
        ),
    )
    op.add_column(
        "semantic_evaluations",
        sa.Column(
            "verifier_independence_level",
            sa.String(length=48),
            server_default=sa.text("'NOT_APPLICABLE'"),
            nullable=False,
        ),
    )
    op.add_column(
        "semantic_evaluations",
        sa.Column(
            "is_cross_provider",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
    )
    op.add_column(
        "semantic_evaluations",
        sa.Column(
            "prompt_version",
            sa.String(length=32),
            server_default=sa.text("'1.0.0'"),
            nullable=False,
        ),
    )

    # Extend expired-lease reaper discovery to cover Stage 2 enrichment leases running on
    # REVIEW_REQUIRED audit runs (where CRITICAL deterministic findings were already persisted).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_fetch_expired_audit_leases(p_limit INT DEFAULT 100)
        RETURNS TABLE (
            audit_run_id UUID,
            tenant_id UUID,
            retry_count INT
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT
                ar.id AS audit_run_id,
                ar.tenant_id,
                ar.retry_count
            FROM public.audit_runs ar
            WHERE (
                ar.status = 'RUNNING'
                OR (ar.status = 'REVIEW_REQUIRED' AND ar.semantic_status = 'PENDING')
            )
              AND ar.lease_expires_at IS NOT NULL
              AND ar.lease_expires_at < NOW()
            ORDER BY ar.lease_expires_at ASC
            LIMIT GREATEST(1, LEAST(p_limit, 500));
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION voxguard_fetch_expired_audit_leases(INT) FROM PUBLIC;")
    op.execute(
        f"GRANT EXECUTE ON FUNCTION voxguard_fetch_expired_audit_leases(INT) TO {app_role};"
    )

    # Narrow discovery helper enabling periodic Celery Beat reclamation of expired review leases.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_fetch_expired_review_claims(p_limit INT DEFAULT 100)
        RETURNS TABLE (
            review_id UUID,
            tenant_id UUID,
            audit_run_id UUID,
            claimed_by VARCHAR
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT
                hr.id AS review_id,
                hr.tenant_id,
                hr.audit_run_id,
                hr.claimed_by
            FROM public.human_reviews hr
            WHERE hr.status = 'CLAIMED'
              AND hr.claim_expires_at IS NOT NULL
              AND hr.claim_expires_at < NOW()
            ORDER BY hr.claim_expires_at ASC
            LIMIT GREATEST(1, LEAST(p_limit, 500));
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION voxguard_fetch_expired_review_claims(INT) FROM PUBLIC;")
    op.execute(
        f"GRANT EXECUTE ON FUNCTION voxguard_fetch_expired_review_claims(INT) TO {app_role};"
    )


def downgrade() -> None:
    app_role = _validated_role_name()

    op.execute("DROP FUNCTION IF EXISTS voxguard_fetch_expired_review_claims(INT);")

    # Restore exact 0007 definition cleanly on downgrade
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_fetch_expired_audit_leases(p_limit INT DEFAULT 100)
        RETURNS TABLE (
            audit_run_id UUID,
            tenant_id UUID,
            retry_count INT
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT
                ar.id AS audit_run_id,
                ar.tenant_id,
                ar.retry_count
            FROM public.audit_runs ar
            WHERE ar.status = 'RUNNING'
              AND ar.lease_expires_at IS NOT NULL
              AND ar.lease_expires_at < NOW()
            ORDER BY ar.lease_expires_at ASC
            LIMIT GREATEST(1, LEAST(p_limit, 500));
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION voxguard_fetch_expired_audit_leases(INT) FROM PUBLIC;")
    op.execute(
        f"GRANT EXECUTE ON FUNCTION voxguard_fetch_expired_audit_leases(INT) TO {app_role};"
    )

    op.drop_column("semantic_evaluations", "prompt_version")
    op.drop_column("semantic_evaluations", "is_cross_provider")
    op.drop_column("semantic_evaluations", "verifier_independence_level")
    op.drop_column("semantic_evaluations", "verification_mode")
    op.drop_column("semantic_evaluations", "verifier_model_version")
