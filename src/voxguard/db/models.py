"""SQLAlchemy 2.x ORM models matching docs/database-design.md."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    desc,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CHAR, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from voxguard.core.ids import uuid7
from voxguard.db.base import Base

TENANT_SCOPED_TABLES: tuple[str, ...] = (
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
    "tenant_memberships",
    "refresh_tokens",
    "api_keys",
    "audit_outbox",
    "semantic_evaluations",
    "semantic_candidates",
    "human_review_events",
)


class Tenant(Base):
    """Tenant registry with quotas, settings, and hashed ingestion API key."""

    __tablename__ = "tenants"
    __table_args__ = (
        CheckConstraint("status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')", name="tenants_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="ACTIVE")
    settings: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    api_key_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class Agent(Base):
    """Autonomous voice agent configuration monitored under a tenant."""

    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_agents_tenant_id_id"),
        UniqueConstraint("tenant_id", "external_agent_id", "environment", name="uq_agents_ext_env"),
        CheckConstraint("environment IN ('PROD', 'STAGING', 'SANDBOX')", name="agents_environment"),
        Index("idx_agents_tenant_active", "tenant_id", "is_active"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False
    )
    external_agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    domain: Mapped[str] = mapped_column(
        String(64), nullable=False, server_default=text("'general'")
    )
    environment: Mapped[str] = mapped_column(String(24), nullable=False)
    default_policy_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class Conversation(Base):
    """Logical call session entity keyed by tenant and external call identifier."""

    __tablename__ = "conversations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_conversations_tenant_id_id"),
        UniqueConstraint("tenant_id", "external_call_id", name="uq_conversations_ext_call"),
        ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agents.tenant_id", "agents.id"],
            name="fk_conversations_tenant_agent",
        ),
        CheckConstraint("direction IN ('INBOUND', 'OUTBOUND')", name="conversations_direction"),
        CheckConstraint("latest_revision_number >= 0", name="conversations_latest_rev_nonneg"),
        CheckConstraint(
            "duration_ms IS NULL OR duration_ms >= 0", name="conversations_duration_nonneg"
        ),
        CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at", name="conversations_time_order"
        ),
        Index("idx_conversations_tenant_started", "tenant_id", desc("started_at")),
        Index("idx_conversations_tenant_agent", "tenant_id", "agent_id", desc("started_at")),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    external_call_id: Mapped[str] = mapped_column(String(128), nullable=False)
    channel: Mapped[str] = mapped_column(String(32), nullable=False, server_default=text("'VOICE'"))
    direction: Mapped[str] = mapped_column(String(16), nullable=False)
    latest_revision_number: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class TranscriptRevision(Base):
    """Immutable versioned redacted transcript snapshot for a conversation."""

    __tablename__ = "transcript_revisions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_transcript_revisions_tenant_id_id"),
        UniqueConstraint("conversation_id", "revision_number", name="uq_revisions_conv_rev_num"),
        UniqueConstraint(
            "tenant_id", "conversation_id", "content_hash", name="uq_revisions_content_hash"
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.id"],
            name="fk_revisions_tenant_conversation",
        ),
        CheckConstraint("revision_number >= 1", name="revisions_num_positive"),
        CheckConstraint(
            "ingest_order_status IN ('ACCEPTED_LATEST', 'OUT_OF_ORDER_STALE')",
            name="revisions_ingest_order",
        ),
        CheckConstraint("turn_count >= 0", name="revisions_turn_count_nonneg"),
        Index(
            "uq_transcript_latest",
            "conversation_id",
            unique=True,
            postgresql_where=text("is_latest = TRUE"),
        ),
        Index(
            "idx_revisions_tenant_conv",
            "tenant_id",
            "conversation_id",
            desc("revision_number"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    conversation_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    revision_number: Mapped[int] = mapped_column(Integer, nullable=False)
    external_revision_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    content_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    is_latest: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    ingest_order_status: Mapped[str] = mapped_column(String(24), nullable=False)
    turn_count: Mapped[int] = mapped_column(Integer, nullable=False)
    pii_redaction_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    turns_redacted: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )



class Policy(Base):
    """Logical policy bundle owned by a tenant."""

    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_policies_tenant_id_id"),
        UniqueConstraint("tenant_id", "policy_key", name="uq_policies_tenant_key"),
        ForeignKeyConstraint(
            ["tenant_id", "active_version_id"],
            ["policy_versions.tenant_id", "policy_versions.id"],
            name="fk_policies_active_version",
            deferrable=True,
            initially="DEFERRED",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False
    )
    policy_key: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    active_version_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class PolicyVersion(Base):
    """Immutable versioned policy rule definitions."""

    __tablename__ = "policy_versions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_policy_versions_tenant_id_id"),
        UniqueConstraint("policy_id", "version_number", name="uq_policy_versions_num"),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["policies.tenant_id", "policies.id"],
            name="fk_policy_versions_tenant_policy",
        ),
        CheckConstraint("version_number >= 1", name="policy_versions_num_positive"),
        CheckConstraint(
            "status IN ('DRAFT', 'PUBLISHED', 'DEPRECATED')", name="policy_versions_status"
        ),
        CheckConstraint(
            "llm_mode IN ('DISABLED', 'RISK_STRATIFIED', 'ALWAYS')",
            name="policy_versions_llm_mode",
        ),
        CheckConstraint(
            "verification_mode IN ('NONE', 'ON_CANDIDATE', 'STRICT')",
            name="policy_versions_verification_mode",
        ),
        Index("idx_policy_versions_lookup", "tenant_id", "policy_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    policy_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="DRAFT")
    llm_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'RISK_STRATIFIED'")
    )
    verification_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'ON_CANDIDATE'")
    )
    rules_spec: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    spec_checksum: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )



class AuditRun(Base):
    """Audit execution linking one transcript_revision to one policy_version."""

    __tablename__ = "audit_runs"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_audit_runs_tenant_id_id"),
        UniqueConstraint(
            "tenant_id",
            "id",
            "transcript_revision_id",
            name="uq_audit_runs_tenant_id_revision",
        ),
        UniqueConstraint(
            "tenant_id",
            "transcript_revision_id",
            "policy_version_id",
            "attempt_group",
            name="uq_audit_runs_rev_pol_attempt",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.id"],
            name="fk_audit_runs_tenant_conversation",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "transcript_revision_id"],
            ["transcript_revisions.tenant_id", "transcript_revisions.id"],
            name="fk_audit_runs_tenant_revision",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_version_id"],
            ["policy_versions.tenant_id", "policy_versions.id"],
            name="fk_audit_runs_tenant_policy_version",
        ),
        CheckConstraint("attempt_group >= 1", name="audit_runs_attempt_group_positive"),
        CheckConstraint(
            "status IN ('QUEUED', 'RUNNING', 'SEMANTIC_QUEUED', 'COMPLETED', "
            "'PARTIALLY_VERIFIED', 'REVIEW_REQUIRED', 'FAILED', 'SUPERSEDED')",
            name="audit_runs_status",
        ),
        CheckConstraint(
            "verification_scope IN ('PENDING', 'FULL_HYBRID', 'DETERMINISTIC_ONLY', "
            "'DETERMINISTIC_ONLY_LLM_DEGRADED')",
            name="audit_runs_verification_scope",
        ),
        CheckConstraint(
            "semantic_status IN ('PENDING', 'SKIPPED_BY_POLICY', 'SUCCEEDED', "
            "'FALLBACK_LOCAL', 'FAILED')",
            name="audit_runs_semantic_status",
        ),
        CheckConstraint(
            "review_status IN ('NOT_REQUIRED', 'PENDING_REVIEW', 'IN_REVIEW', 'RESOLVED')",
            name="audit_runs_review_status",
        ),
        CheckConstraint(
            "risk_score >= 0.0 AND risk_score <= 1.0", name="audit_runs_risk_score_range"
        ),
        CheckConstraint(
            "overall_severity IN ('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="audit_runs_overall_severity",
        ),
        CheckConstraint("violation_count >= 0", name="audit_runs_violation_count_nonneg"),
        CheckConstraint("retry_count >= 0", name="audit_runs_retry_count_nonneg"),
        # Audit completeness & safety invariants
        CheckConstraint(
            "status != 'COMPLETED' OR semantic_status = 'SUCCEEDED'",
            name="audit_runs_completed_requires_semantic",
        ),
        CheckConstraint(
            "NOT is_safe_verified OR "
            "(status = 'COMPLETED' AND violation_count = 0 AND semantic_status = 'SUCCEEDED')",
            name="audit_runs_safe_verified_invariant",
        ),
        CheckConstraint(
            "overall_severity != 'CRITICAL' "
            "OR (status = 'REVIEW_REQUIRED' AND review_status IN ('PENDING_REVIEW', 'IN_REVIEW')) "
            "OR (status IN ('COMPLETED', 'PARTIALLY_VERIFIED') AND review_status = 'RESOLVED') "
            "OR status IN ('FAILED', 'SUPERSEDED')",
            name="audit_runs_critical_requires_review",
        ),
        Index(
            "idx_audit_runs_reaper",
            "status",
            "lease_expires_at",
            postgresql_where=text("status IN ('QUEUED', 'SEMANTIC_QUEUED', 'RUNNING')"),
        ),
        Index("idx_audit_runs_tenant_created", "tenant_id", desc("created_at")),
        Index(
            "idx_audit_runs_tenant_review",
            "tenant_id",
            "review_status",
            "overall_severity",
            desc("created_at"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    conversation_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    transcript_revision_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    policy_version_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    attempt_group: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    status: Mapped[str] = mapped_column(String(24), nullable=False, server_default=text("'QUEUED'"))
    verification_scope: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'PENDING'")
    )
    semantic_status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'PENDING'")
    )
    review_status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'NOT_REQUIRED'")
    )
    is_safe_verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    is_fallback_mode: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    risk_score: Mapped[Decimal] = mapped_column(
        Numeric(5, 4), nullable=False, server_default=text("0.0")
    )
    overall_severity: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'NONE'")
    )
    violation_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    llm_invoked: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    llm_provider: Mapped[str | None] = mapped_column(String(32), nullable=True)
    llm_tokens_in: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    llm_tokens_out: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    locked_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ai_failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class Violation(Base):
    """Policy violation or safety breach detected during an audit run."""

    __tablename__ = "violations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_violations_tenant_id_id"),
        UniqueConstraint("tenant_id", "id", "audit_run_id", name="uq_violations_tenant_id_run"),
        UniqueConstraint(
            "audit_run_id",
            "rule_id",
            "primary_turn_index",
            "detector_type",
            name="uq_violations_idempotent",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            ondelete="CASCADE",
            name="fk_violations_tenant_audit_run",
        ),
        CheckConstraint(
            "severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name="violations_severity"
        ),
        CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="violations_conf_range"),
        CheckConstraint(
            "calibrated_confidence >= 0.0 AND calibrated_confidence <= 1.0",
            name="violations_cal_conf_range",
        ),
        CheckConstraint(
            "detector_type IN ('DETERMINISTIC', 'LLM_SEMANTIC', 'HYBRID')",
            name="violations_detector_type",
        ),
        CheckConstraint(
            "verification_status IN ('DETERMINISTIC_EXACT', 'VERIFIER_CONFIRMED', "
            "'VERIFIER_UNCERTAIN', 'GROUNDING_FAILED')",
            name="violations_verification_status",
        ),
        CheckConstraint("primary_turn_index >= 0", name="violations_turn_nonneg"),
        Index("idx_violations_tenant_sev", "tenant_id", "severity", desc("created_at")),
        Index("idx_violations_audit_run", "audit_run_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    audit_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    calibrated_confidence: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    detector_type: Mapped[str] = mapped_column(String(24), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(24), nullable=False)
    primary_turn_index: Mapped[int] = mapped_column(Integer, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    detector_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )



class EvidenceSegment(Base):
    """Exact redacted transcript span proving a violation."""

    __tablename__ = "evidence_segments"
    __table_args__ = (
        UniqueConstraint(
            "violation_id",
            "turn_index",
            "char_start",
            "char_end",
            name="uq_evidence_span",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "violation_id", "audit_run_id"],
            ["violations.tenant_id", "violations.id", "violations.audit_run_id"],
            ondelete="CASCADE",
            name="fk_evidence_tenant_violation_run",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "audit_run_id", "transcript_revision_id"],
            [
                "audit_runs.tenant_id",
                "audit_runs.id",
                "audit_runs.transcript_revision_id",
            ],
            name="fk_evidence_tenant_run_revision",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "transcript_revision_id"],
            ["transcript_revisions.tenant_id", "transcript_revisions.id"],
            name="fk_evidence_tenant_revision",
        ),
        CheckConstraint("turn_index >= 0", name="evidence_turn_nonneg"),
        CheckConstraint("char_start >= 0", name="evidence_char_start_nonneg"),
        CheckConstraint("char_end > char_start", name="evidence_char_end_gt_start"),
        CheckConstraint(
            "speaker_role IN ('AGENT', 'USER', 'SYSTEM')", name="evidence_speaker_role"
        ),
        Index("idx_evidence_violation", "violation_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    audit_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    violation_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    transcript_revision_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    turn_index: Mapped[int] = mapped_column(Integer, nullable=False)
    char_start: Mapped[int] = mapped_column(Integer, nullable=False)
    char_end: Mapped[int] = mapped_column(Integer, nullable=False)
    speaker_role: Mapped[str] = mapped_column(String(16), nullable=False)
    excerpt_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    excerpt_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )



class HumanReview(Base):
    """Human-in-the-loop review queue entry and adjudication decision."""

    __tablename__ = "human_reviews"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_human_reviews_tenant_id_id"),
        UniqueConstraint(
            "audit_run_id",
            "violation_id",
            name="uq_human_reviews_run_violation",
            postgresql_nulls_not_distinct=True,
        ),
        ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            name="fk_human_reviews_tenant_audit_run",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "violation_id"],
            ["violations.tenant_id", "violations.id"],
            name="fk_human_reviews_tenant_violation",
        ),
        CheckConstraint("priority BETWEEN 1 AND 100", name="human_reviews_priority_range"),
        CheckConstraint(
            "trigger_reason IN ('CRITICAL_SEVERITY', 'UNCERTAINTY_BAND', "
            "'VERIFIER_DISAGREEMENT', 'LLM_UNAVAILABLE', 'MANUAL_FLAG')",
            name="human_reviews_trigger_reason",
        ),
        CheckConstraint(
            "status IN ('PENDING', 'CLAIMED', 'RESOLVED', 'EXPIRED')",
            name="human_reviews_status",
        ),
        CheckConstraint(
            "decision IS NULL OR decision IN "
            "('CONFIRMED', 'FALSE_POSITIVE', 'SEVERITY_OVERRIDDEN', 'ESCALATED')",
            name="human_reviews_decision",
        ),
        CheckConstraint(
            "(status = 'RESOLVED' AND decision IS NOT NULL AND "
            "reviewer_id IS NOT NULL AND resolved_at IS NOT NULL) OR status != 'RESOLVED'",
            name="human_reviews_resolved_fields",
        ),
        Index(
            "idx_reviews_queue",
            "tenant_id",
            "status",
            desc("priority"),
            "created_at",
            postgresql_where=text("status IN ('PENDING', 'CLAIMED')"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    audit_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    violation_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("50"))
    trigger_reason: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'PENDING'")
    )
    claimed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    claim_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    decision: Mapped[str | None] = mapped_column(String(24), nullable=True)
    reviewer_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reviewer_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class ProcessingEvent(Base):
    """Append-only, hash-chained audit trail for pipeline and review lifecycle."""

    __tablename__ = "processing_events"
    __table_args__ = (
        UniqueConstraint("audit_run_id", "idempotency_token", name="uq_events_idempotency"),
        ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            name="fk_events_tenant_audit_run",
        ),
        CheckConstraint(
            "actor_type IN ('API', 'WORKER', 'REAPER', 'REVIEWER', 'SYSTEM')",
            name="events_actor_type",
        ),
        Index("idx_events_audit_seq", "audit_run_id", "created_at", "seq_no"),
        Index("idx_events_tenant_type", "tenant_id", "event_type", desc("created_at")),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    audit_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    seq_no: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    stage: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(24), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_token: Mapped[str | None] = mapped_column(String(128), nullable=True)
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    prev_event_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )



class IdempotencyRecord(Base):
    """HTTP ingestion idempotency ledger keyed by tenant, endpoint, and key."""

    __tablename__ = "idempotency_records"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), primary_key=True
    )
    endpoint: Mapped[str] = mapped_column(String(128), primary_key=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), primary_key=True)
    request_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    response_body: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class User(Base):
    """Global operator user identity authenticated via Argon2id credentials."""

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("email", name="uq_users_email"),
        CheckConstraint("email = lower(email)", name="users_email_lowercase"),
        CheckConstraint("status IN ('ACTIVE', 'DISABLED', 'LOCKED')", name="users_status"),
        CheckConstraint("token_version >= 1", name="users_token_version_positive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'ACTIVE'")
    )
    token_version: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class TenantMembership(Base):
    """Tenant-scoped RBAC membership binding a user to a tenant and role."""

    __tablename__ = "tenant_memberships"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_tenant_memberships_tenant_id_id"),
        UniqueConstraint("tenant_id", "user_id", name="uq_tenant_memberships_tenant_user"),
        CheckConstraint(
            "role IN ('TENANT_ADMIN', 'AUDITOR', 'REVIEWER', 'READ_ONLY_OPERATOR')",
            name="tenant_memberships_role",
        ),
        CheckConstraint(
            "status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')",
            name="tenant_memberships_status",
        ),
        Index("idx_memberships_user", "user_id", "status"),
        Index("idx_memberships_tenant_role", "tenant_id", "role", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'ACTIVE'")
    )
    invited_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class RefreshToken(Base):
    """Tenant-scoped hashed refresh tokens supporting rotation and replay detection."""

    __tablename__ = "refresh_tokens"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_refresh_tokens_tenant_id_id"),
        UniqueConstraint("token_hash", name="uq_refresh_tokens_token_hash"),
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["tenant_memberships.tenant_id", "tenant_memberships.user_id"],
            ondelete="RESTRICT",
            name="fk_refresh_tokens_tenant_membership",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "replaced_by_id"],
            ["refresh_tokens.tenant_id", "refresh_tokens.id"],
            deferrable=True,
            initially="DEFERRED",
            name="fk_refresh_tokens_replaced_by",
        ),
        CheckConstraint("expires_at > created_at", name="refresh_tokens_expires_after_created"),
        CheckConstraint(
            "replaced_by_id IS NULL OR revoked_at IS NOT NULL",
            name="refresh_tokens_replaced_must_be_revoked",
        ),
        CheckConstraint(
            "revocation_reason IS NULL OR revocation_reason IN ("
            "'LOGOUT', 'ROTATED', 'REPLAY_DETECTED', 'ADMIN_REVOKED', "
            "'MEMBERSHIP_SUSPENDED', 'PASSWORD_CHANGED', 'EXPIRED')",
            name="refresh_tokens_revocation_reason",
        ),
        Index("idx_refresh_tokens_family", "tenant_id", "family_id"),
        Index("idx_refresh_tokens_user", "tenant_id", "user_id", desc("created_at")),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    family_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    token_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    issued_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    replaced_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )



class ApiKey(Base):
    """Tenant-scoped machine-to-machine API key with prefix lookup and HMAC-SHA256 hash."""

    __tablename__ = "api_keys"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_api_keys_tenant_id_id"),
        UniqueConstraint("key_prefix", name="uq_api_keys_key_prefix"),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["tenant_memberships.tenant_id", "tenant_memberships.user_id"],
            ondelete="RESTRICT",
            name="fk_api_keys_creator_membership",
        ),
        CheckConstraint(
            "role IN ('INGEST_SERVICE', 'READ_ONLY_OPERATOR')",
            name="api_keys_role",
        ),
        CheckConstraint("status IN ('ACTIVE', 'REVOKED')", name="api_keys_status"),
        CheckConstraint(
            "(status = 'REVOKED' AND revoked_at IS NOT NULL) OR "
            "(status = 'ACTIVE' AND revoked_at IS NULL)",
            name="api_keys_revoked_state",
        ),
        Index("idx_api_keys_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    key_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    role: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'INGEST_SERVICE'")
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'ACTIVE'")
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AuditOutbox(Base):
    """Transactional outbox record guaranteeing durable Celery task dispatch."""

    __tablename__ = "audit_outbox"
    __table_args__ = (
        UniqueConstraint("audit_run_id", "task_name", name="uq_audit_outbox_run_task"),
        ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            ondelete="CASCADE",
            name="fk_audit_outbox_tenant_audit_run",
        ),
        CheckConstraint(
            "status IN ('PENDING', 'DISPATCHED', 'DEAD_LETTER')",
            name="audit_outbox_status",
        ),
        CheckConstraint("dispatch_attempts >= 0", name="audit_outbox_attempts_nonneg"),
        Index(
            "idx_audit_outbox_pending",
            "status",
            "available_at",
            postgresql_where=text("status = 'PENDING'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    audit_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    task_name: Mapped[str] = mapped_column(
        String(128), nullable=False, server_default=text("'voxguard.audit.deterministic'")
    )
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'PENDING'")
    )
    dispatch_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    dispatched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class SemanticEvaluation(Base):
    """Per-audit-run semantic selection, provider telemetry, token usage, cost, and errors."""

    __tablename__ = "semantic_evaluations"
    __table_args__ = (
        UniqueConstraint("audit_run_id", name="uq_semantic_evaluations_audit_run"),
        ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            ondelete="CASCADE",
            name="fk_semantic_eval_tenant_run",
        ),
        CheckConstraint(
            "configured_sample_rate >= 0.0 AND configured_sample_rate <= 1.0",
            name="semantic_eval_sample_rate_range",
        ),
        CheckConstraint(
            "input_tokens >= 0 AND output_tokens >= 0 "
            "AND verifier_input_tokens >= 0 AND verifier_output_tokens >= 0",
            name="semantic_eval_tokens_nonneg",
        ),
        CheckConstraint("estimated_cost_usd >= 0.0", name="semantic_eval_cost_nonneg"),
        CheckConstraint("execution_duration_ms >= 0", name="semantic_eval_duration_nonneg"),
        Index("idx_semantic_eval_tenant_created", "tenant_id", desc("created_at")),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    audit_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    selected_for_semantic: Mapped[bool] = mapped_column(Boolean, nullable=False)
    selection_reason: Mapped[str] = mapped_column(String(64), nullable=False)
    configured_sample_rate: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    provider_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verifier_provider_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verifier_model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    verifier_model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verification_mode: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'ON_CANDIDATE'")
    )
    verifier_independence_level: Mapped[str] = mapped_column(
        String(48), nullable=False, server_default=text("'NOT_APPLICABLE'")
    )
    is_cross_provider: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    prompt_version: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'1.0.0'")
    )
    input_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    verifier_input_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    verifier_output_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    estimated_cost_usd: Mapped[Decimal] = mapped_column(
        Numeric(10, 6), nullable=False, server_default=text("0.0")
    )
    execution_duration_ms: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    failure_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class SemanticCandidate(Base):
    """Append-only record of initial semantic claims, evidence checks, and verifier outcomes."""

    __tablename__ = "semantic_candidates"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            ondelete="CASCADE",
            name="fk_semantic_cand_tenant_run",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "transcript_revision_id"],
            ["transcript_revisions.tenant_id", "transcript_revisions.id"],
            name="fk_semantic_cand_tenant_rev",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_version_id"],
            ["policy_versions.tenant_id", "policy_versions.id"],
            name="fk_semantic_cand_tenant_pv",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "persisted_violation_id"],
            ["violations.tenant_id", "violations.id"],
            name="fk_semantic_cand_tenant_violation",
        ),
        CheckConstraint(
            "claimed_severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="semantic_cand_severity",
        ),
        CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0", name="semantic_cand_conf_range"
        ),
        CheckConstraint(
            "verifier_confidence IS NULL OR "
            "(verifier_confidence >= 0.0 AND verifier_confidence <= 1.0)",
            name="semantic_cand_ver_conf_range",
        ),
        CheckConstraint(
            "verifier_decision IN ('CONFIRMED', 'REJECTED', 'NEEDS_HUMAN_REVIEW', "
            "'INSUFFICIENT_EVIDENCE', 'SKIPPED_UNVERIFIED')",
            name="semantic_cand_verifier_decision",
        ),
        CheckConstraint(
            "final_status IN ('CONFIRMED_VIOLATION', 'REJECTED', 'UNVERIFIED', "
            "'NEEDS_HUMAN_REVIEW')",
            name="semantic_cand_final_status",
        ),
        CheckConstraint(
            "final_status = 'CONFIRMED_VIOLATION' OR persisted_violation_id IS NULL",
            name="semantic_cand_rejected_no_violation",
        ),
        Index(
            "idx_semantic_cand_audit_run",
            "tenant_id",
            "audit_run_id",
            "created_at",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    audit_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    transcript_revision_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    policy_version_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version_str: Mapped[str] = mapped_column(String(32), nullable=False)
    claimed_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    turn_index: Mapped[int] = mapped_column(Integer, nullable=False)
    char_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    char_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    quoted_excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    reasoning_summary: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_context_refs: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    raw_model_record: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    evidence_verified: Mapped[bool] = mapped_column(Boolean, nullable=False)
    evidence_failure_reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
    verifier_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    verifier_confidence: Mapped[Decimal | None] = mapped_column(Numeric(5, 4), nullable=True)
    verifier_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    disagreement_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    final_status: Mapped[str] = mapped_column(String(32), nullable=False)
    persisted_violation_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class HumanReviewEvent(Base):
    """Append-only history log of human review creation, claims, escalations, and resolutions."""

    __tablename__ = "human_review_events"
    __table_args__ = (
        UniqueConstraint("human_review_id", "seq_no", name="uq_human_review_events_seq"),
        ForeignKeyConstraint(
            ["tenant_id", "human_review_id"],
            ["human_reviews.tenant_id", "human_reviews.id"],
            ondelete="CASCADE",
            name="fk_review_events_tenant_review",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "audit_run_id"],
            ["audit_runs.tenant_id", "audit_runs.id"],
            ondelete="CASCADE",
            name="fk_review_events_tenant_run",
        ),
        CheckConstraint("seq_no >= 1", name="human_review_events_seq_pos"),
        CheckConstraint(
            "action IN ('CREATED', 'CLAIMED', 'ESCALATED', 'RESOLVED', 'CLAIM_EXPIRED')",
            name="human_review_events_action",
        ),
        CheckConstraint(
            "decision IS NULL OR decision IN ("
            "'CONFIRMED', 'FALSE_POSITIVE', 'SEVERITY_OVERRIDDEN', 'ESCALATED')",
            name="human_review_events_decision",
        ),
        Index(
            "idx_review_events_lookup",
            "tenant_id",
            "human_review_id",
            "seq_no",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    human_review_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    audit_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    seq_no: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    decision: Mapped[str | None] = mapped_column(String(24), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
