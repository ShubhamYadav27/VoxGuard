"""Initial VoxGuard PostgreSQL 16 schema, constraints, and indexes.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-03
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tenants",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column(
            "settings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("api_key_hash", postgresql.CHAR(length=64), nullable=False),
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
            "status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')",
            name="tenants_status",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_tenants"),
        sa.UniqueConstraint("slug", name="uq_tenants_slug"),
    )

    op.create_table(
        "agents",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("external_agent_id", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column(
            "domain",
            sa.String(length=64),
            server_default=sa.text("'general'"),
            nullable=False,
        ),
        sa.Column("environment", sa.String(length=24), nullable=False),
        sa.Column("default_policy_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "is_active",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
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
            "environment IN ('PROD', 'STAGING', 'SANDBOX')",
            name="agents_environment",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_agents_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_agents"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_agents_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "external_agent_id",
            "environment",
            name="uq_agents_ext_env",
        ),
    )
    op.create_index("idx_agents_tenant_active", "agents", ["tenant_id", "is_active"])

    op.create_table(
        "conversations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("external_call_id", sa.String(length=128), nullable=False),
        sa.Column(
            "channel",
            sa.String(length=32),
            server_default=sa.text("'VOICE'"),
            nullable=False,
        ),
        sa.Column("direction", sa.String(length=16), nullable=False),
        sa.Column(
            "latest_revision_number",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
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
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "direction IN ('INBOUND', 'OUTBOUND')",
            name="conversations_direction",
        ),
        sa.CheckConstraint(
            "latest_revision_number >= 0",
            name="conversations_latest_rev_nonneg",
        ),
        sa.CheckConstraint(
            "duration_ms IS NULL OR duration_ms >= 0",
            name="conversations_duration_nonneg",
        ),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at",
            name="conversations_time_order",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_conversations_tenant_id_tenants",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agents.tenant_id", "agents.id"],
            name="fk_conversations_tenant_agent",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_conversations"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_conversations_tenant_id_id"),
        sa.UniqueConstraint("tenant_id", "external_call_id", name="uq_conversations_ext_call"),
    )
    op.create_index(
        "idx_conversations_tenant_started",
        "conversations",
        ["tenant_id", sa.text("started_at DESC")],
    )
    op.create_index(
        "idx_conversations_tenant_agent",
        "conversations",
        ["tenant_id", "agent_id", sa.text("started_at DESC")],
    )

    op.create_table(
        "transcript_revisions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("conversation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("revision_number", sa.Integer(), nullable=False),
        sa.Column("external_revision_id", sa.String(length=128), nullable=True),
        sa.Column("content_hash", postgresql.CHAR(length=64), nullable=False),
        sa.Column(
            "is_latest",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("ingest_order_status", sa.String(length=24), nullable=False),
        sa.Column("turn_count", sa.Integer(), nullable=False),
        sa.Column(
            "pii_redaction_summary",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "turns_redacted",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "revision_number >= 1",
            name="revisions_num_positive",
        ),
        sa.CheckConstraint(
            "ingest_order_status IN ('ACCEPTED_LATEST', 'OUT_OF_ORDER_STALE')",
            name="revisions_ingest_order",
        ),
        sa.CheckConstraint(
            "turn_count >= 0",
            name="revisions_turn_count_nonneg",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.id"],
            name="fk_revisions_tenant_conversation",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_transcript_revisions"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_transcript_revisions_tenant_id_id"),
        sa.UniqueConstraint(
            "conversation_id",
            "revision_number",
            name="uq_revisions_conv_rev_num",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "conversation_id",
            "content_hash",
            name="uq_revisions_content_hash",
        ),
    )
    op.create_index(
        "uq_transcript_latest",
        "transcript_revisions",
        ["conversation_id"],
        unique=True,
        postgresql_where=sa.text("is_latest = TRUE"),
    )
    op.create_index(
        "idx_revisions_tenant_conv",
        "transcript_revisions",
        ["tenant_id", "conversation_id", sa.text("revision_number DESC")],
    )

    op.create_table(
        "policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("policy_key", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column(
            "description",
            sa.Text(),
            server_default=sa.text("''"),
            nullable=False,
        ),
        sa.Column("active_version_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_policies_tenant_id_tenants",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_policies"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_policies_tenant_id_id"),
        sa.UniqueConstraint("tenant_id", "policy_key", name="uq_policies_tenant_key"),
    )

    op.create_table(
        "policy_versions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("policy_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column(
            "llm_mode",
            sa.String(length=24),
            server_default=sa.text("'RISK_STRATIFIED'"),
            nullable=False,
        ),
        sa.Column(
            "verification_mode",
            sa.String(length=24),
            server_default=sa.text("'ON_CANDIDATE'"),
            nullable=False,
        ),
        sa.Column("rules_spec", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("spec_checksum", postgresql.CHAR(length=64), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "version_number >= 1",
            name="policy_versions_num_positive",
        ),
        sa.CheckConstraint(
            "status IN ('DRAFT', 'PUBLISHED', 'DEPRECATED')",
            name="policy_versions_status",
        ),
        sa.CheckConstraint(
            "llm_mode IN ('DISABLED', 'RISK_STRATIFIED', 'ALWAYS')",
            name="policy_versions_llm_mode",
        ),
        sa.CheckConstraint(
            "verification_mode IN ('NONE', 'ON_CANDIDATE', 'STRICT')",
            name="policy_versions_verification_mode",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["policies.tenant_id", "policies.id"],
            name="fk_policy_versions_tenant_policy",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_policy_versions"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_policy_versions_tenant_id_id"),
        sa.UniqueConstraint("policy_id", "version_number", name="uq_policy_versions_num"),
    )
    op.create_index(
        "idx_policy_versions_lookup",
        "policy_versions",
        ["tenant_id", "policy_id", "status"],
    )

    op.create_foreign_key(
        "fk_policies_active_version",
        "policies",
        "policy_versions",
        ["tenant_id", "active_version_id"],
        ["tenant_id", "id"],
        deferrable=True,
        initially="DEFERRED",
    )

    op.create_table(
        "audit_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("conversation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("transcript_revision_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("policy_version_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "attempt_group",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'QUEUED'"),
            nullable=False,
        ),
        sa.Column(
            "verification_scope",
            sa.String(length=32),
            server_default=sa.text("'PENDING'"),
            nullable=False,
        ),
        sa.Column(
            "semantic_status",
            sa.String(length=24),
            server_default=sa.text("'PENDING'"),
            nullable=False,
        ),
        sa.Column(
            "review_status",
            sa.String(length=24),
            server_default=sa.text("'NOT_REQUIRED'"),
            nullable=False,
        ),
        sa.Column(
            "is_safe_verified",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "is_fallback_mode",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "risk_score",
            sa.Numeric(precision=5, scale=4),
            server_default=sa.text("0.0"),
            nullable=False,
        ),
        sa.Column(
            "overall_severity",
            sa.String(length=16),
            server_default=sa.text("'NONE'"),
            nullable=False,
        ),
        sa.Column(
            "violation_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "llm_invoked",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("llm_provider", sa.String(length=32), nullable=True),
        sa.Column("llm_tokens_in", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("llm_tokens_out", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("retry_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("locked_by", sa.String(length=128), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("failure_code", sa.String(length=64), nullable=True),
        sa.Column("ai_failure_code", sa.String(length=64), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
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
            "attempt_group >= 1", name="audit_runs_attempt_group_positive"
        ),
        sa.CheckConstraint(
            "status IN ('QUEUED', 'RUNNING', 'SEMANTIC_QUEUED', 'COMPLETED', "
            "'PARTIALLY_VERIFIED', 'REVIEW_REQUIRED', 'FAILED', 'SUPERSEDED')",
            name="audit_runs_status",
        ),
        sa.CheckConstraint(
            "verification_scope IN ('PENDING', 'FULL_HYBRID', 'DETERMINISTIC_ONLY', "
            "'DETERMINISTIC_ONLY_LLM_DEGRADED')",
            name="audit_runs_verification_scope",
        ),
        sa.CheckConstraint(
            "semantic_status IN ('PENDING', 'SKIPPED_BY_POLICY', 'SUCCEEDED', "
            "'FALLBACK_LOCAL', 'FAILED')",
            name="audit_runs_semantic_status",
        ),
        sa.CheckConstraint(
            "review_status IN ('NOT_REQUIRED', 'PENDING_REVIEW', 'IN_REVIEW', 'RESOLVED')",
            name="audit_runs_review_status",
        ),
        sa.CheckConstraint(
            "risk_score >= 0.0 AND risk_score <= 1.0",
            name="audit_runs_risk_score_range",
        ),
        sa.CheckConstraint(
            "overall_severity IN ('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="audit_runs_overall_severity",
        ),
        sa.CheckConstraint(
            "violation_count >= 0",
            name="audit_runs_violation_count_nonneg",
        ),
        sa.CheckConstraint(
            "retry_count >= 0",
            name="audit_runs_retry_count_nonneg",
        ),
        sa.CheckConstraint(
            "status != 'COMPLETED' OR semantic_status = 'SUCCEEDED'",
            name="audit_runs_completed_requires_semantic",
        ),
        sa.CheckConstraint(
            "NOT is_safe_verified OR "
            "(status = 'COMPLETED' AND violation_count = 0 AND semantic_status = 'SUCCEEDED')",
            name="audit_runs_safe_verified_invariant",
        ),
        sa.CheckConstraint(
            "overall_severity != 'CRITICAL' OR "
            "status IN ('REVIEW_REQUIRED', 'FAILED', 'SUPERSEDED') OR "
            "review_status = 'RESOLVED'",
            name="audit_runs_critical_requires_review",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.id"],
            name="fk_audit_runs_tenant_conversation",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "transcript_revision_id"],
            ["transcript_revisions.tenant_id", "transcript_revisions.id"],
            name="fk_audit_runs_tenant_revision",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_version_id"],
            ["policy_versions.tenant_id", "policy_versions.id"],
            name="fk_audit_runs_tenant_policy_version",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_runs"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_audit_runs_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "transcript_revision_id",
            name="uq_audit_runs_tenant_id_revision",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "transcript_revision_id",
            "policy_version_id",
            "attempt_group",
            name="uq_audit_runs_rev_pol_attempt",
        ),
    )
    op.create_index(
        "idx_audit_runs_reaper",
        "audit_runs",
        ["status", "lease_expires_at"],
        postgresql_where=sa.text("status IN ('QUEUED', 'SEMANTIC_QUEUED', 'RUNNING')"),
    )
    op.create_index(
        "idx_audit_runs_tenant_created",
        "audit_runs",
        ["tenant_id", sa.text("created_at DESC")],
    )
    op.create_index(
        "idx_audit_runs_tenant_review",
        "audit_runs",
        ["tenant_id", "review_status", "overall_severity", sa.text("created_at DESC")],
    )

    op.create_table(
        "violations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("audit_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Numeric(precision=5, scale=4), nullable=False),
        sa.Column("calibrated_confidence", sa.Numeric(precision=5, scale=4), nullable=False),
        sa.Column("detector_type", sa.String(length=24), nullable=False),
        sa.Column("verification_status", sa.String(length=24), nullable=False),
        sa.Column("primary_turn_index", sa.Integer(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "detector_metadata",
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
        sa.CheckConstraint(
            "severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="violations_severity",
        ),
        sa.CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="violations_conf_range",
        ),
        sa.CheckConstraint(
            "calibrated_confidence >= 0.0 AND calibrated_confidence <= 1.0",
            name="violations_cal_conf_range",
        ),
        sa.CheckConstraint(
            "detector_type IN ('DETERMINISTIC', 'LLM_SEMANTIC', 'HYBRID')",
            name="violations_detector_type",
        ),
        sa.CheckConstraint(
            "verification_status IN ('DETERMINISTIC_EXACT', 'VERIFIER_CONFIRMED', "
            "'VERIFIER_UNCERTAIN', 'GROUNDING_FAILED')",
            name="violations_verification_status",
        ),
        sa.CheckConstraint("primary_turn_index >= 0", name="violations_turn_nonneg"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            name="fk_violations_tenant_audit_run",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_violations"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_violations_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "audit_run_id",
            name="uq_violations_tenant_id_run",
        ),
        sa.UniqueConstraint(
            "audit_run_id",
            "rule_id",
            "primary_turn_index",
            "detector_type",
            name="uq_violations_idempotent",
        ),
    )
    op.create_index(
        "idx_violations_tenant_sev",
        "violations",
        ["tenant_id", "severity", sa.text("created_at DESC")],
    )
    op.create_index("idx_violations_audit_run", "violations", ["audit_run_id"])

    op.create_table(
        "evidence_segments",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("audit_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("violation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("transcript_revision_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("turn_index", sa.Integer(), nullable=False),
        sa.Column("char_start", sa.Integer(), nullable=False),
        sa.Column("char_end", sa.Integer(), nullable=False),
        sa.Column("speaker_role", sa.String(length=16), nullable=False),
        sa.Column("excerpt_redacted", sa.Text(), nullable=False),
        sa.Column("excerpt_hash", postgresql.CHAR(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("turn_index >= 0", name="evidence_turn_nonneg"),
        sa.CheckConstraint(
            "char_start >= 0", name="evidence_char_start_nonneg"
        ),
        sa.CheckConstraint(
            "char_end > char_start", name="evidence_char_end_gt_start"
        ),
        sa.CheckConstraint(
            "speaker_role IN ('AGENT', 'USER', 'SYSTEM')",
            name="evidence_speaker_role",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "violation_id", "audit_run_id"],
            ["violations.tenant_id", "violations.id", "violations.audit_run_id"],
            name="fk_evidence_tenant_violation_run",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "audit_run_id", "transcript_revision_id"],
            [
                "audit_runs.tenant_id",
                "audit_runs.id",
                "audit_runs.transcript_revision_id",
            ],
            name="fk_evidence_tenant_run_revision",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "transcript_revision_id"],
            ["transcript_revisions.tenant_id", "transcript_revisions.id"],
            name="fk_evidence_tenant_revision",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_evidence_segments"),
        sa.UniqueConstraint(
            "violation_id",
            "turn_index",
            "char_start",
            "char_end",
            name="uq_evidence_span",
        ),
    )
    op.create_index("idx_evidence_violation", "evidence_segments", ["violation_id"])

    # Database-enforced invariant: evidence turn_index & character span must resolve inside
    # the referenced transcript_revision's turns_redacted array.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_validate_evidence_span()
        RETURNS TRIGGER AS $$
        DECLARE
            v_turn_count INT;
            v_turn_text TEXT;
        BEGIN
            SELECT tr.turn_count, (tr.turns_redacted -> NEW.turn_index ->> 'text_redacted')
            INTO v_turn_count, v_turn_text
            FROM transcript_revisions tr
            WHERE tr.tenant_id = NEW.tenant_id AND tr.id = NEW.transcript_revision_id;

            IF v_turn_count IS NULL THEN
                RAISE EXCEPTION
                    'Evidence references unknown transcript_revision %',
                    NEW.transcript_revision_id;
            END IF;

            IF NEW.turn_index >= v_turn_count OR v_turn_text IS NULL THEN
                RAISE EXCEPTION
                    'Evidence turn_index % out of bounds (turn_count=%)',
                    NEW.turn_index, v_turn_count;
            END IF;

            IF NEW.char_end > char_length(v_turn_text) THEN
                RAISE EXCEPTION
                    'Evidence char_end % exceeds turn text length %',
                    NEW.char_end, char_length(v_turn_text);
            END IF;

            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_evidence_validate_span
        BEFORE INSERT OR UPDATE ON evidence_segments
        FOR EACH ROW
        EXECUTE FUNCTION voxguard_validate_evidence_span();
        """
    )

    op.create_table(
        "human_reviews",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("audit_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("violation_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("priority", sa.Integer(), server_default=sa.text("50"), nullable=False),
        sa.Column("trigger_reason", sa.String(length=64), nullable=False),
        sa.Column(
            "status", sa.String(length=24), server_default=sa.text("'PENDING'"), nullable=False
        ),
        sa.Column("claimed_by", sa.String(length=128), nullable=True),
        sa.Column("claim_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision", sa.String(length=24), nullable=True),
        sa.Column("reviewer_id", sa.String(length=128), nullable=True),
        sa.Column("reviewer_notes", sa.Text(), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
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
            "priority BETWEEN 1 AND 100", name="human_reviews_priority_range"
        ),
        sa.CheckConstraint(
            "trigger_reason IN ('CRITICAL_SEVERITY', 'UNCERTAINTY_BAND', "
            "'VERIFIER_DISAGREEMENT', 'LLM_UNAVAILABLE', 'MANUAL_FLAG')",
            name="human_reviews_trigger_reason",
        ),
        sa.CheckConstraint(
            "status IN ('PENDING', 'CLAIMED', 'RESOLVED', 'EXPIRED')",
            name="human_reviews_status",
        ),
        sa.CheckConstraint(
            "decision IS NULL OR decision IN "
            "('CONFIRMED', 'FALSE_POSITIVE', 'SEVERITY_OVERRIDDEN', 'ESCALATED')",
            name="human_reviews_decision",
        ),
        sa.CheckConstraint(
            "(status = 'RESOLVED' AND decision IS NOT NULL AND "
            "reviewer_id IS NOT NULL AND resolved_at IS NOT NULL) OR status != 'RESOLVED'",
            name="human_reviews_resolved_fields",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            name="fk_human_reviews_tenant_audit_run",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "violation_id"],
            ["violations.tenant_id", "violations.id"],
            name="fk_human_reviews_tenant_violation",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_human_reviews"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_human_reviews_tenant_id_id"),
        sa.UniqueConstraint(
            "audit_run_id",
            "violation_id",
            name="uq_human_reviews_run_violation",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(
        "idx_reviews_queue",
        "human_reviews",
        ["tenant_id", "status", sa.text("priority DESC"), "created_at"],
        postgresql_where=sa.text("status IN ('PENDING', 'CLAIMED')"),
    )

    op.create_table(
        "processing_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("audit_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("seq_no", sa.BigInteger(), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("stage", sa.String(length=32), nullable=False),
        sa.Column("actor_type", sa.String(length=24), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("idempotency_token", sa.String(length=128), nullable=True),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("prev_event_hash", postgresql.CHAR(length=64), nullable=False),
        sa.Column("event_hash", postgresql.CHAR(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "actor_type IN ('API', 'WORKER', 'REAPER', 'REVIEWER', 'SYSTEM')",
            name="events_actor_type",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            name="fk_events_tenant_audit_run",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_processing_events"),
        sa.UniqueConstraint("audit_run_id", "idempotency_token", name="uq_events_idempotency"),
    )
    op.create_index(
        "idx_events_audit_seq",
        "processing_events",
        ["audit_run_id", "created_at", "seq_no"],
    )
    op.create_index(
        "idx_events_tenant_type",
        "processing_events",
        ["tenant_id", "event_type", sa.text("created_at DESC")],
    )

    op.create_table(
        "idempotency_records",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("endpoint", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_hash", postgresql.CHAR(length=64), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("response_body", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_idempotency_records_tenant_id_tenants",
        ),
        sa.PrimaryKeyConstraint(
            "tenant_id", "endpoint", "idempotency_key", name="pk_idempotency_records"
        ),
    )


def downgrade() -> None:
    op.drop_table("idempotency_records")
    op.drop_index("idx_events_tenant_type", table_name="processing_events")
    op.drop_index("idx_events_audit_seq", table_name="processing_events")
    op.drop_table("processing_events")
    op.drop_index("idx_reviews_queue", table_name="human_reviews")
    op.drop_table("human_reviews")
    op.execute("DROP TRIGGER IF EXISTS trg_evidence_validate_span ON evidence_segments;")
    op.execute("DROP FUNCTION IF EXISTS voxguard_validate_evidence_span();")
    op.drop_index("idx_evidence_violation", table_name="evidence_segments")
    op.drop_table("evidence_segments")
    op.drop_index("idx_violations_audit_run", table_name="violations")
    op.drop_index("idx_violations_tenant_sev", table_name="violations")
    op.drop_table("violations")
    op.drop_index("idx_audit_runs_tenant_review", table_name="audit_runs")
    op.drop_index("idx_audit_runs_tenant_created", table_name="audit_runs")
    op.drop_index("idx_audit_runs_reaper", table_name="audit_runs")
    op.drop_table("audit_runs")
    op.drop_constraint("fk_policies_active_version", "policies", type_="foreignkey")
    op.drop_index("idx_policy_versions_lookup", table_name="policy_versions")
    op.drop_table("policy_versions")
    op.drop_table("policies")
    op.drop_index("idx_revisions_tenant_conv", table_name="transcript_revisions")
    op.drop_index("uq_transcript_latest", table_name="transcript_revisions")
    op.drop_table("transcript_revisions")
    op.drop_index("idx_conversations_tenant_agent", table_name="conversations")
    op.drop_index("idx_conversations_tenant_started", table_name="conversations")
    op.drop_table("conversations")
    op.drop_index("idx_agents_tenant_active", table_name="agents")
    op.drop_table("agents")
    op.drop_table("tenants")
