"""Phase 4 semantic evaluations, immutable semantic candidates, and human review events.

Revision ID: 0008_semantic_and_reviews
Revises: 0007_ingestion_outbox
Create Date: 2026-12-04
"""

import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from voxguard.core.config import get_settings

revision: str = "0008_semantic_and_reviews"
down_revision: str | Sequence[str] | None = "0007_ingestion_outbox"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PHASE4_TABLES: tuple[str, ...] = (
    "semantic_evaluations",
    "semantic_candidates",
    "human_review_events",
)


def _validated_role_name() -> str:
    role = get_settings().voxguard_app_db_user
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise ValueError(f"Invalid VOXGUARD_APP_DB_USER identifier: {role!r}")
    return role


def upgrade() -> None:
    app_role = _validated_role_name()

    op.create_table(
        "semantic_evaluations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("audit_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("selected_for_semantic", sa.Boolean(), nullable=False),
        sa.Column("selection_reason", sa.String(length=64), nullable=False),
        sa.Column("configured_sample_rate", sa.Numeric(precision=5, scale=4), nullable=False),
        sa.Column("provider_name", sa.String(length=64), nullable=True),
        sa.Column("model_name", sa.String(length=128), nullable=True),
        sa.Column("model_version", sa.String(length=64), nullable=True),
        sa.Column("verifier_provider_name", sa.String(length=64), nullable=True),
        sa.Column("verifier_model_name", sa.String(length=128), nullable=True),
        sa.Column("input_tokens", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("output_tokens", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "verifier_input_tokens", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column(
            "verifier_output_tokens", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column(
            "estimated_cost_usd",
            sa.Numeric(precision=10, scale=6),
            server_default=sa.text("0.0"),
            nullable=False,
        ),
        sa.Column(
            "execution_duration_ms", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column("failure_status", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "configured_sample_rate >= 0.0 AND configured_sample_rate <= 1.0",
            name="semantic_eval_sample_rate_range",
        ),
        sa.CheckConstraint(
            "input_tokens >= 0 AND output_tokens >= 0 "
            "AND verifier_input_tokens >= 0 AND verifier_output_tokens >= 0",
            name="semantic_eval_tokens_nonneg",
        ),
        sa.CheckConstraint("estimated_cost_usd >= 0.0", name="semantic_eval_cost_nonneg"),
        sa.CheckConstraint("execution_duration_ms >= 0", name="semantic_eval_duration_nonneg"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            name="fk_semantic_eval_tenant_run",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_semantic_evaluations"),
        sa.UniqueConstraint("audit_run_id", name="uq_semantic_evaluations_audit_run"),
    )
    op.create_index(
        "idx_semantic_eval_tenant_created",
        "semantic_evaluations",
        ["tenant_id", sa.text("created_at DESC")],
    )

    op.create_table(
        "semantic_candidates",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("audit_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("transcript_revision_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("policy_version_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("policy_id", sa.String(length=128), nullable=False),
        sa.Column("policy_version_str", sa.String(length=32), nullable=False),
        sa.Column("claimed_severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Numeric(precision=5, scale=4), nullable=False),
        sa.Column("turn_index", sa.Integer(), nullable=False),
        sa.Column("char_start", sa.Integer(), nullable=True),
        sa.Column("char_end", sa.Integer(), nullable=True),
        sa.Column("quoted_excerpt", sa.Text(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("reasoning_summary", sa.Text(), nullable=False),
        sa.Column(
            "supporting_context_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "raw_model_record",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("evidence_verified", sa.Boolean(), nullable=False),
        sa.Column("evidence_failure_reason", sa.String(length=128), nullable=True),
        sa.Column("verifier_decision", sa.String(length=32), nullable=False),
        sa.Column("verifier_confidence", sa.Numeric(precision=5, scale=4), nullable=True),
        sa.Column("verifier_reason", sa.Text(), nullable=True),
        sa.Column("disagreement_reason", sa.Text(), nullable=True),
        sa.Column("final_status", sa.String(length=32), nullable=False),
        sa.Column("persisted_violation_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "claimed_severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="semantic_cand_severity",
        ),
        sa.CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0", name="semantic_cand_conf_range"
        ),
        sa.CheckConstraint(
            "verifier_confidence IS NULL OR "
            "(verifier_confidence >= 0.0 AND verifier_confidence <= 1.0)",
            name="semantic_cand_ver_conf_range",
        ),
        sa.CheckConstraint(
            "verifier_decision IN ('CONFIRMED', 'REJECTED', 'NEEDS_HUMAN_REVIEW', "
            "'INSUFFICIENT_EVIDENCE', 'SKIPPED_UNVERIFIED')",
            name="semantic_cand_verifier_decision",
        ),
        sa.CheckConstraint(
            "final_status IN ('CONFIRMED_VIOLATION', 'REJECTED', 'UNVERIFIED', "
            "'NEEDS_HUMAN_REVIEW')",
            name="semantic_cand_final_status",
        ),
        sa.CheckConstraint(
            "final_status = 'CONFIRMED_VIOLATION' OR persisted_violation_id IS NULL",
            name="semantic_cand_rejected_no_violation",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            name="fk_semantic_cand_tenant_run",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "transcript_revision_id"],
            ["transcript_revisions.tenant_id", "transcript_revisions.id"],
            name="fk_semantic_cand_tenant_rev",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_version_id"],
            ["policy_versions.tenant_id", "policy_versions.id"],
            name="fk_semantic_cand_tenant_pv",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "persisted_violation_id"],
            ["violations.tenant_id", "violations.id"],
            name="fk_semantic_cand_tenant_violation",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_semantic_candidates"),
    )
    op.create_index(
        "idx_semantic_cand_audit_run",
        "semantic_candidates",
        ["tenant_id", "audit_run_id", "created_at"],
    )

    op.create_table(
        "human_review_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("human_review_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("audit_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("seq_no", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("decision", sa.String(length=24), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("seq_no >= 1", name="human_review_events_seq_pos"),
        sa.CheckConstraint(
            "action IN ('CREATED', 'CLAIMED', 'ESCALATED', 'RESOLVED', 'CLAIM_EXPIRED')",
            name="human_review_events_action",
        ),
        sa.CheckConstraint(
            "decision IS NULL OR decision IN ("
            "'CONFIRMED', 'FALSE_POSITIVE', 'SEVERITY_OVERRIDDEN', 'ESCALATED')",
            name="human_review_events_decision",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "human_review_id"],
            ["human_reviews.tenant_id", "human_reviews.id"],
            name="fk_review_events_tenant_review",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            name="fk_review_events_tenant_run",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_human_review_events"),
        sa.UniqueConstraint("human_review_id", "seq_no", name="uq_human_review_events_seq"),
    )
    op.create_index(
        "idx_review_events_lookup",
        "human_review_events",
        ["tenant_id", "human_review_id", "seq_no"],
    )

    for table in PHASE4_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_policy ON {table}
                USING (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                )
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                );
            """
        )
        op.execute(f"REVOKE ALL ON TABLE {table} FROM {app_role};")

    # semantic_evaluations allows status updates on retry;
    # semantic_candidates and human_review_events remain append-only.
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE semantic_evaluations TO {app_role};")
    op.execute(f"GRANT SELECT, INSERT ON TABLE semantic_candidates TO {app_role};")
    op.execute(f"GRANT SELECT, INSERT ON TABLE human_review_events TO {app_role};")


def downgrade() -> None:
    app_role = _validated_role_name()

    for table in reversed(PHASE4_TABLES):
        op.execute(f"REVOKE ALL ON TABLE {table} FROM {app_role};")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_policy ON {table};")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    op.drop_index("idx_review_events_lookup", table_name="human_review_events")
    op.drop_table("human_review_events")

    op.drop_index("idx_semantic_cand_audit_run", table_name="semantic_candidates")
    op.drop_table("semantic_candidates")

    op.drop_index("idx_semantic_eval_tenant_created", table_name="semantic_evaluations")
    op.drop_table("semantic_evaluations")
