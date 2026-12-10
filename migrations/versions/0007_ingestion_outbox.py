"""Phase 3 transactional outbox, revision-latest rotation trigger, and reaper helpers.

Revision ID: 0007_ingestion_outbox
Revises: 0006_identity_auth
Create Date: 2026-12-03
"""

import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from voxguard.core.config import get_settings

revision: str = "0007_ingestion_outbox"
down_revision: str | Sequence[str] | None = "0006_identity_auth"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _validated_role_name() -> str:
    role = get_settings().voxguard_app_db_user
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise ValueError(f"Invalid VOXGUARD_APP_DB_USER identifier: {role!r}")
    return role


def upgrade() -> None:
    app_role = _validated_role_name()

    op.create_table(
        "audit_outbox",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("audit_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "task_name",
            sa.String(length=128),
            server_default=sa.text("'voxguard.audit.deterministic'"),
            nullable=False,
        ),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'PENDING'"),
            nullable=False,
        ),
        sa.Column(
            "dispatch_attempts",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column(
            "available_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("dispatched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('PENDING', 'DISPATCHED', 'DEAD_LETTER')",
            name="audit_outbox_status",
        ),
        sa.CheckConstraint(
            "dispatch_attempts >= 0",
            name="audit_outbox_attempts_nonneg",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            name="fk_audit_outbox_tenant_audit_run",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_outbox"),
        sa.UniqueConstraint("audit_run_id", "task_name", name="uq_audit_outbox_run_task"),
    )
    op.create_index(
        "idx_audit_outbox_pending",
        "audit_outbox",
        ["status", "available_at"],
        postgresql_where=sa.text("status = 'PENDING'"),
    )

    op.execute("ALTER TABLE audit_outbox ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE audit_outbox FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY tenant_isolation_policy ON audit_outbox
            USING (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            );
        """
    )

    # Least-privilege grants for voxguard_app (SELECT, INSERT, UPDATE only; zero DELETE)
    op.execute(f"REVOKE ALL ON TABLE audit_outbox FROM {app_role};")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE audit_outbox TO {app_role};")

    # Preserve strict immutability of transcript_revisions for voxguard_app (no UPDATE grant)
    # while letting ingestion explicitly demote older revisions once newer revision is validated.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_demote_prior_latest_revisions(
            p_tenant_id UUID,
            p_conversation_id UUID,
            p_new_revision_number INT
        )
        RETURNS VOID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_ctx_tenant UUID;
        BEGIN
            v_ctx_tenant := NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
            IF v_ctx_tenant IS DISTINCT FROM p_tenant_id THEN
                RAISE EXCEPTION 'Tenant context mismatch in revision rotation';
            END IF;

            IF EXISTS (
                SELECT 1
                FROM public.transcript_revisions tr
                WHERE tr.tenant_id = p_tenant_id
                  AND tr.conversation_id = p_conversation_id
                  AND tr.revision_number >= p_new_revision_number
            ) THEN
                RAISE EXCEPTION
                    'Cannot promote rev % when newer/equal rev exists for conv %',
                    p_new_revision_number, p_conversation_id;
            END IF;

            UPDATE public.transcript_revisions
            SET is_latest = FALSE
            WHERE tenant_id = p_tenant_id
              AND conversation_id = p_conversation_id
              AND is_latest = TRUE
              AND revision_number < p_new_revision_number;
        END;
        $$;
        """
    )
    op.execute(
        "REVOKE ALL ON FUNCTION voxguard_demote_prior_latest_revisions(UUID, UUID, INT) "
        "FROM PUBLIC;"
    )
    op.execute(
        f"GRANT EXECUTE ON FUNCTION voxguard_demote_prior_latest_revisions(UUID, UUID, INT) "
        f"TO {app_role};"
    )

    # Narrow SECURITY DEFINER metadata discovery helpers so worker outbox/lease reapers can
    # schedule tenant-scoped recovery under voxguard_app without exposing transcripts or BYPASSRLS.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_fetch_due_outbox_jobs(p_limit INT DEFAULT 100)
        RETURNS TABLE (
            outbox_id UUID,
            tenant_id UUID,
            audit_run_id UUID,
            task_name VARCHAR,
            dispatch_attempts INT
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT
                ao.id AS outbox_id,
                ao.tenant_id,
                ao.audit_run_id,
                ao.task_name,
                ao.dispatch_attempts
            FROM public.audit_outbox ao
            WHERE ao.status = 'PENDING'
              AND ao.available_at <= NOW()
            ORDER BY ao.available_at ASC, ao.created_at ASC
            LIMIT GREATEST(1, LEAST(p_limit, 500));
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION voxguard_fetch_due_outbox_jobs(INT) FROM PUBLIC;")
    op.execute(
        f"GRANT EXECUTE ON FUNCTION voxguard_fetch_due_outbox_jobs(INT) TO {app_role};"
    )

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


def downgrade() -> None:
    app_role = _validated_role_name()

    op.execute("DROP FUNCTION IF EXISTS voxguard_fetch_expired_audit_leases(INT);")
    op.execute("DROP FUNCTION IF EXISTS voxguard_fetch_due_outbox_jobs(INT);")
    op.execute(
        "DROP FUNCTION IF EXISTS voxguard_demote_prior_latest_revisions(UUID, UUID, INT);"
    )

    op.execute(f"REVOKE ALL ON TABLE audit_outbox FROM {app_role};")
    op.execute("DROP POLICY IF EXISTS tenant_isolation_policy ON audit_outbox;")
    op.execute("ALTER TABLE audit_outbox NO FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE audit_outbox DISABLE ROW LEVEL SECURITY;")

    op.drop_index("idx_audit_outbox_pending", table_name="audit_outbox")
    op.drop_table("audit_outbox")
