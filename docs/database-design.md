# VoxGuard — Database Design & Tenant Isolation

> **Database Engine:** PostgreSQL 16
> **ORM / Migrations:** SQLAlchemy 2.0 + Alembic (`0001_initial_schema` .. `0009_semantic_hardening`)
> **Schema Footprint:** **20 PostgreSQL tables** across Phases 1–4 (`src/voxguard/db/models.py`)
> **Isolation Strategy:** Shared-schema multi-tenancy enforced via composite `(tenant_id, id)` foreign keys **plus** PostgreSQL `FORCE ROW LEVEL SECURITY` under non-superuser `voxguard_app` (`voxguard_admin` reserved exclusively for migrations).

---

## 1. Design Principles & Invariants

1. **Zero Cross-Tenant Leakage (Defense in Depth):**
   - Every tenant-scoped table carries a non-null `tenant_id UUID`.
   - Every foreign key between tenant-scoped tables uses **composite keys `(tenant_id, parent_id)`** referencing `UNIQUE (tenant_id, id)` on the parent table. This makes it structurally impossible at the SQL constraint level to link a `violation` or `audit_run` in Tenant A to a `conversation` or `policy_version` in Tenant B.
   - **PostgreSQL Row-Level Security (RLS)** is enabled and `FORCE`d on all tenant tables, bound to session variable `app.current_tenant_id`. Even if an application query omits `.where(Model.tenant_id == ...)`, PostgreSQL returns zero rows rather than leaking data.
2. **Immutability of Audited Snapshots:**
   - `transcript_revisions` and published `policy_versions` are append-only/immutable once referenced by an `audit_run`. This guarantees every historical `violation` and `evidence_segment` remains reproducible forever.
3. **Database-Enforced Idempotency:**
   - Unique constraints on `(tenant_id, external_call_id)`, `(conversation_id, revision_number)`, `(tenant_id, transcript_revision_id, policy_version_id, attempt_group)`, and `(audit_run_id, rule_id, primary_turn_index, detector_type)` prevent duplicate work under at-least-once Celery retries.
4. **Time-Ordered UUIDv7 Primary Keys:**
   - Primary keys use `UUID` (generated as UUIDv7 in application layer) for globally unique IDs with B-tree index locality (reducing page splits at 100k–1M calls/day).

---

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    tenants ||--o{ agents : owns
    tenants ||--o{ policies : defines
    tenants ||--o{ conversations : ingests
    agents ||--o{ conversations : handles
    policies ||--o{ policy_versions : versions
    conversations ||--o{ transcript_revisions : has
    transcript_revisions ||--o{ audit_runs : evaluated_by
    policy_versions ||--o{ audit_runs : governs
    audit_runs ||--o{ violations : detects
    audit_runs ||--o{ processing_events : logs
    violations ||--o{ evidence_segments : supported_by
    transcript_revisions ||--o{ evidence_segments : anchors
    violations ||--o{ human_reviews : reviewed_in
    audit_runs ||--o{ human_reviews : escalates_to

    tenants {
        uuid id PK
        text slug UK
        text name
        text status
        jsonb settings
    }
    agents {
        uuid id PK
        uuid tenant_id FK
        text external_agent_id
        text name
        text environment
    }
    conversations {
        uuid id PK
        uuid tenant_id FK
        uuid agent_id FK
        text external_call_id
        int latest_revision_number
        timestamptz started_at
    }
    transcript_revisions {
        uuid id PK
        uuid tenant_id FK
        uuid conversation_id FK
        int revision_number
        char64 content_hash
        boolean is_latest
        jsonb turns_redacted
    }
    policies {
        uuid id PK
        uuid tenant_id FK
        text key
        text name
        uuid active_version_id
    }
    policy_versions {
        uuid id PK
        uuid tenant_id FK
        uuid policy_id FK
        int version_number
        text status
        jsonb rules_spec
    }
    audit_runs {
        uuid id PK
        uuid tenant_id FK
        uuid conversation_id FK
        uuid transcript_revision_id FK
        uuid policy_version_id FK
        text status
        text review_status
        int version
    }
    violations {
        uuid id PK
        uuid tenant_id FK
        uuid audit_run_id FK
        text rule_id
        text severity
        numeric confidence
        text detector_type
        text verification_status
    }
    evidence_segments {
        uuid id PK
        uuid tenant_id FK
        uuid violation_id FK
        uuid transcript_revision_id FK
        int turn_index
        int char_start
        int char_end
    }
    human_reviews {
        uuid id PK
        uuid tenant_id FK
        uuid audit_run_id FK
        uuid violation_id FK
        text status
        text decision
    }
    processing_events {
        uuid id PK
        uuid tenant_id FK
        uuid audit_run_id FK
        text event_type
        text stage
        jsonb payload
    }
```

---

## 3. Core Tables Specification

### 3.1 `tenants`
Stores tenant configuration, rate-limit quotas, LLM routing preferences, and encryption metadata.
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `slug VARCHAR(64) NOT NULL UNIQUE`
  - `name VARCHAR(255) NOT NULL`
  - `status VARCHAR(24) NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED'))`
  - `settings JSONB NOT NULL DEFAULT '{}'::jsonb` (e.g., `llm_sample_rate`, `pii_redaction_mode`, `uncertainty_low`, `uncertainty_high`)
  - `api_key_hash CHAR(64) NOT NULL` (SHA-256 of API key / HMAC with pepper; or separate `api_keys` table)
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`

### 3.2 `agents`
Represents autonomous voice agent configurations monitored under a tenant.
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT`
  - `external_agent_id VARCHAR(128) NOT NULL`
  - `name VARCHAR(255) NOT NULL`
  - `domain VARCHAR(64) NOT NULL DEFAULT 'general'` (e.g., `collections`, `wealth_advisory`, `kyc_onboarding`)
  - `environment VARCHAR(24) NOT NULL CHECK (environment IN ('PROD', 'STAGING', 'SANDBOX'))`
  - `default_policy_id UUID NULL`
  - `is_active BOOLEAN NOT NULL DEFAULT TRUE`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `UNIQUE (tenant_id, id)` *(target for composite FKs)*
  - `UNIQUE (tenant_id, external_agent_id, environment)`
  - `INDEX idx_agents_tenant_active ON agents(tenant_id, is_active)`

### 3.3 `conversations`
Logical call session entity keyed by tenant + external call identifier.
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL REFERENCES tenants(id)`
  - `agent_id UUID NOT NULL`
  - `external_call_id VARCHAR(128) NOT NULL`
  - `channel VARCHAR(32) NOT NULL DEFAULT 'VOICE'`
  - `direction VARCHAR(16) NOT NULL CHECK (direction IN ('INBOUND', 'OUTBOUND'))`
  - `latest_revision_number INT NOT NULL DEFAULT 0 CHECK (latest_revision_number >= 0)`
  - `started_at TIMESTAMPTZ NOT NULL`
  - `ended_at TIMESTAMPTZ NULL`
  - `duration_ms INT NULL CHECK (duration_ms IS NULL OR duration_ms >= 0)`
  - `metadata JSONB NOT NULL DEFAULT '{}'::jsonb` *(caller metadata with PII stripped)*
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `UNIQUE (tenant_id, id)`
  - `UNIQUE (tenant_id, external_call_id)` *(prevents duplicate logical calls)*
  - `FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id)`
  - `CHECK (ended_at IS NULL OR ended_at >= started_at)`
  - `INDEX idx_conversations_tenant_started ON conversations(tenant_id, started_at DESC)`
  - `INDEX idx_conversations_tenant_agent ON conversations(tenant_id, agent_id, started_at DESC)`

### 3.4 `transcript_revisions`
Immutable versioned transcript snapshots for a conversation.
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL`
  - `conversation_id UUID NOT NULL`
  - `revision_number INT NOT NULL CHECK (revision_number >= 1)`
  - `external_revision_id VARCHAR(128) NULL`
  - `content_hash CHAR(64) NOT NULL` *(SHA-256 of canonical redacted turns)*
  - `is_latest BOOLEAN NOT NULL DEFAULT FALSE`
  - `ingest_order_status VARCHAR(24) NOT NULL CHECK (ingest_order_status IN ('ACCEPTED_LATEST', 'OUT_OF_ORDER_STALE'))`
  - `turn_count INT NOT NULL CHECK (turn_count >= 0)`
  - `pii_redaction_summary JSONB NOT NULL DEFAULT '{}'::jsonb` *(counts by PII type, zero raw PII)*
  - `turns_redacted JSONB NOT NULL` *(array of `{turn_index, role, start_ms, end_ms, text_redacted, normalized_text}`)*
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `UNIQUE (tenant_id, id)`
  - `UNIQUE (conversation_id, revision_number)`
  - `UNIQUE (tenant_id, conversation_id, content_hash)` *(deduplicates identical re-deliveries)*
  - `UNIQUE PARTIAL INDEX uq_transcript_latest ON transcript_revisions(conversation_id) WHERE is_latest = TRUE` *(hard DB invariant: at most one latest revision per conversation)*
  - `FOREIGN KEY (tenant_id, conversation_id) REFERENCES conversations(tenant_id, id)`
  - `INDEX idx_revisions_tenant_conv ON transcript_revisions(tenant_id, conversation_id, revision_number DESC)`

### 3.5 `policies`
Logical policy bundle (e.g., `rbi-collections-v1`, `wealth-suitability-guard`).
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL REFERENCES tenants(id)`
  - `policy_key VARCHAR(128) NOT NULL`
  - `name VARCHAR(255) NOT NULL`
  - `description TEXT NOT NULL DEFAULT ''`
  - `active_version_id UUID NULL`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `UNIQUE (tenant_id, id)`
  - `UNIQUE (tenant_id, policy_key)`

### 3.6 `policy_versions`
Immutable versioned rule definitions (deterministic invariants + semantic rubrics + routing thresholds).
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL`
  - `policy_id UUID NOT NULL`
  - `version_number INT NOT NULL CHECK (version_number >= 1)`
  - `status VARCHAR(24) NOT NULL CHECK (status IN ('DRAFT', 'PUBLISHED', 'DEPRECATED'))`
  - `llm_mode VARCHAR(24) NOT NULL DEFAULT 'RISK_STRATIFIED' CHECK (llm_mode IN ('DISABLED', 'RISK_STRATIFIED', 'ALWAYS'))`
  - `verification_mode VARCHAR(24) NOT NULL DEFAULT 'ON_CANDIDATE' CHECK (verification_mode IN ('NONE', 'ON_CANDIDATE', 'STRICT'))`
  - `rules_spec JSONB NOT NULL` *(validated against Pydantic `PolicyRulesSpec`: deterministic rules, state invariants, semantic criteria, severity weights)*
  - `spec_checksum CHAR(64) NOT NULL`
  - `published_at TIMESTAMPTZ NULL`
  - `created_by VARCHAR(128) NOT NULL`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `UNIQUE (tenant_id, id)`
  - `UNIQUE (policy_id, version_number)`
  - `FOREIGN KEY (tenant_id, policy_id) REFERENCES policies(tenant_id, id)`
  - `INDEX idx_policy_versions_lookup ON policy_versions(tenant_id, policy_id, status)`

*(Deferred FK from `policies(tenant_id, active_version_id)` -> `policy_versions(tenant_id, id)` ensures active version always belongs to the same tenant.)*

### 3.7 `audit_runs`
Execution record linking one `transcript_revision` to one `policy_version`, managing distributed worker leases, verification completeness, and review lifecycle.
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL`
  - `conversation_id UUID NOT NULL`
  - `transcript_revision_id UUID NOT NULL`
  - `policy_version_id UUID NOT NULL`
  - `attempt_group INT NOT NULL DEFAULT 1 CHECK (attempt_group >= 1)` *(supports explicit manual re-audits without mutating historical run)*
  - `status VARCHAR(24) NOT NULL CHECK (status IN ('QUEUED', 'RUNNING', 'SEMANTIC_QUEUED', 'COMPLETED', 'PARTIALLY_VERIFIED', 'REVIEW_REQUIRED', 'FAILED', 'SUPERSEDED'))`
  - `verification_scope VARCHAR(32) NOT NULL DEFAULT 'PENDING' CHECK (verification_scope IN ('PENDING', 'FULL_HYBRID', 'DETERMINISTIC_ONLY', 'DETERMINISTIC_ONLY_LLM_DEGRADED'))`
  - `semantic_status VARCHAR(24) NOT NULL DEFAULT 'PENDING' CHECK (semantic_status IN ('PENDING', 'SKIPPED_BY_POLICY', 'SUCCEEDED', 'FALLBACK_LOCAL', 'FAILED'))`
  - `review_status VARCHAR(24) NOT NULL DEFAULT 'NOT_REQUIRED' CHECK (review_status IN ('NOT_REQUIRED', 'PENDING_REVIEW', 'IN_REVIEW', 'RESOLVED'))`
  - `is_safe_verified BOOLEAN NOT NULL DEFAULT FALSE` *(TRUE only when full hybrid verification succeeded with zero violations)*
  - `is_fallback_mode BOOLEAN NOT NULL DEFAULT FALSE` *(TRUE when `local_fallback` executed instead of live LLM)*
  - `risk_score NUMERIC(5,4) NOT NULL DEFAULT 0.0 CHECK (risk_score >= 0.0 AND risk_score <= 1.0)`
  - `overall_severity VARCHAR(16) NOT NULL DEFAULT 'NONE' CHECK (overall_severity IN ('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))`
  - `violation_count INT NOT NULL DEFAULT 0 CHECK (violation_count >= 0)`
  - `llm_invoked BOOLEAN NOT NULL DEFAULT FALSE`
  - `llm_provider VARCHAR(32) NULL` (`gemini`, `openai`, `local_fallback`)
  - `llm_tokens_in INT NOT NULL DEFAULT 0`
  - `llm_tokens_out INT NOT NULL DEFAULT 0`
  - `version INT NOT NULL DEFAULT 1` *(optimistic concurrency control)*
  - `retry_count INT NOT NULL DEFAULT 0 CHECK (retry_count >= 0)`
  - `locked_by VARCHAR(128) NULL`
  - `lease_expires_at TIMESTAMPTZ NULL`
  - `failure_code VARCHAR(64) NULL`
  - `ai_failure_code VARCHAR(64) NULL` *(explicitly preserved even if Stage 1 deterministic findings exist)*
  - `started_at TIMESTAMPTZ NULL`
  - `completed_at TIMESTAMPTZ NULL`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `UNIQUE (tenant_id, id)`
  - `UNIQUE (tenant_id, id, transcript_revision_id)` *(referenced by `evidence_segments` to guarantee revision consistency)*
  - `UNIQUE (tenant_id, transcript_revision_id, policy_version_id, attempt_group)`
  - `CHECK (status != 'COMPLETED' OR semantic_status = 'SUCCEEDED')` *(DB invariant: skipped/failed/fallback semantic runs can never masquerade as `COMPLETED`)*
  - `CHECK (NOT is_safe_verified OR (status = 'COMPLETED' AND violation_count = 0 AND semantic_status = 'SUCCEEDED'))` *(DB invariant: LLM failure/skip can never mark call safe)*
  - `CHECK (overall_severity != 'CRITICAL' OR status IN ('REVIEW_REQUIRED', 'FAILED', 'SUPERSEDED') OR review_status = 'RESOLVED')` *(DB invariant: critical findings preserved regardless of aggregate risk score)*
  - `FOREIGN KEY (tenant_id, conversation_id) REFERENCES conversations(tenant_id, id)`
  - `FOREIGN KEY (tenant_id, transcript_revision_id) REFERENCES transcript_revisions(tenant_id, id)`
  - `FOREIGN KEY (tenant_id, policy_version_id) REFERENCES policy_versions(tenant_id, id)`
  - `INDEX idx_audit_runs_reaper ON audit_runs(status, lease_expires_at) WHERE status IN ('QUEUED', 'SEMANTIC_QUEUED', 'RUNNING')` *(partial index keeps lease reaper O(active jobs))*
  - `INDEX idx_audit_runs_tenant_created ON audit_runs(tenant_id, created_at DESC)`
  - `INDEX idx_audit_runs_tenant_review ON audit_runs(tenant_id, review_status, overall_severity, created_at DESC)`

### 3.8 `violations`
Individual policy violations or safety breaches found during an `audit_run`.
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL`
  - `audit_run_id UUID NOT NULL`
  - `rule_id VARCHAR(128) NOT NULL`
  - `category VARCHAR(64) NOT NULL` (e.g., `KYC_BYPASS`, `MISLEADING_PROMISE`, `PII_EXPOSURE`, `COERCIVE_LANGUAGE`, `PROMPT_INJECTION`)
  - `severity VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))`
  - `confidence NUMERIC(5,4) NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0)`
  - `calibrated_confidence NUMERIC(5,4) NOT NULL CHECK (calibrated_confidence >= 0.0 AND calibrated_confidence <= 1.0)`
  - `detector_type VARCHAR(24) NOT NULL CHECK (detector_type IN ('DETERMINISTIC', 'LLM_SEMANTIC', 'HYBRID'))`
  - `verification_status VARCHAR(24) NOT NULL CHECK (verification_status IN ('DETERMINISTIC_EXACT', 'VERIFIER_CONFIRMED', 'VERIFIER_UNCERTAIN', 'GROUNDING_FAILED'))`
  - `primary_turn_index INT NOT NULL CHECK (primary_turn_index >= 0)`
  - `rationale TEXT NOT NULL`
  - `detector_metadata JSONB NOT NULL DEFAULT '{}'::jsonb` *(model name, prompt version, verifier verdict)*
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `UNIQUE (tenant_id, id)`
  - `UNIQUE (tenant_id, id, audit_run_id)` *(referenced by `evidence_segments`)*
  - `UNIQUE (audit_run_id, rule_id, primary_turn_index, detector_type)` *(idempotent retry protection)*
  - `FOREIGN KEY (tenant_id, audit_run_id) REFERENCES audit_runs(tenant_id, id) ON DELETE CASCADE`
  - `INDEX idx_violations_tenant_sev ON violations(tenant_id, severity, created_at DESC)`
  - `INDEX idx_violations_audit_run ON violations(audit_run_id)`

### 3.9 `evidence_segments`
Exact transcript spans proving a violation, anchored strictly against `turns_redacted` of the audited `transcript_revision`.
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL`
  - `audit_run_id UUID NOT NULL`
  - `violation_id UUID NOT NULL`
  - `transcript_revision_id UUID NOT NULL`
  - `turn_index INT NOT NULL CHECK (turn_index >= 0)`
  - `char_start INT NOT NULL CHECK (char_start >= 0)`
  - `char_end INT NOT NULL`
  - `speaker_role VARCHAR(16) NOT NULL CHECK (speaker_role IN ('AGENT', 'USER', 'SYSTEM'))`
  - `excerpt_redacted TEXT NOT NULL`
  - `excerpt_hash CHAR(64) NOT NULL`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `CHECK (char_end > char_start)` *(hard DB invariant: non-empty valid character span)*
  - `UNIQUE (violation_id, turn_index, char_start, char_end)`
  - `FOREIGN KEY (tenant_id, violation_id, audit_run_id) REFERENCES violations(tenant_id, id, audit_run_id) ON DELETE CASCADE`
  - `FOREIGN KEY (tenant_id, audit_run_id, transcript_revision_id) REFERENCES audit_runs(tenant_id, id, transcript_revision_id)` *(guarantees evidence resolves to the exact audited `transcript_revision`)*
  - `FOREIGN KEY (tenant_id, transcript_revision_id) REFERENCES transcript_revisions(tenant_id, id)`
  - `INDEX idx_evidence_violation ON evidence_segments(violation_id)`

### 3.10 `human_reviews`
Human-in-the-loop review queue items and final adjudication decisions.
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL`
  - `audit_run_id UUID NOT NULL`
  - `violation_id UUID NULL` *(nullable if escalating an uncertain whole-run score or `LLM_UNAVAILABLE`)*
  - `priority INT NOT NULL DEFAULT 50 CHECK (priority BETWEEN 1 AND 100)`
  - `trigger_reason VARCHAR(64) NOT NULL CHECK (trigger_reason IN ('CRITICAL_SEVERITY', 'UNCERTAINTY_BAND', 'VERIFIER_DISAGREEMENT', 'LLM_UNAVAILABLE', 'MANUAL_FLAG'))`
  - `status VARCHAR(24) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'CLAIMED', 'RESOLVED', 'EXPIRED'))`
  - `claimed_by VARCHAR(128) NULL`
  - `claim_expires_at TIMESTAMPTZ NULL`
  - `decision VARCHAR(24) NULL CHECK (decision IN ('CONFIRMED', 'FALSE_POSITIVE', 'SEVERITY_OVERRIDDEN', 'ESCALATED'))`
  - `reviewer_id VARCHAR(128) NULL`
  - `reviewer_notes TEXT NULL`
  - `resolved_at TIMESTAMPTZ NULL`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `UNIQUE (tenant_id, id)`
  - `UNIQUE NULLS NOT DISTINCT (audit_run_id, violation_id)` *(PostgreSQL 15+: prevents duplicate review tickets for same violation OR duplicate whole-run NULL tickets)*
  - `FOREIGN KEY (tenant_id, audit_run_id) REFERENCES audit_runs(tenant_id, id)`
  - `FOREIGN KEY (tenant_id, violation_id) REFERENCES violations(tenant_id, id)`
  - `CHECK ((status = 'RESOLVED' AND decision IS NOT NULL AND reviewer_id IS NOT NULL AND resolved_at IS NOT NULL) OR status != 'RESOLVED')`
  - `INDEX idx_reviews_queue ON human_reviews(tenant_id, status, priority DESC, created_at ASC) WHERE status IN ('PENDING', 'CLAIMED')`

### 3.11 `processing_events`
Append-only, hash-chained audit trail of every pipeline step, state transition, verifier output, and human decision. *(Note: DB-resident SHA-256 chaining detects uncoordinated/application-layer tampering; mitigating privileged DBA tampering via external WORM/Object-Lock hash anchoring is deferred as a post-MVP enhancement—see `docs/threat-model.md`.)*
- **Columns:**
  - `id UUID PRIMARY KEY`
  - `tenant_id UUID NOT NULL`
  - `audit_run_id UUID NOT NULL`
  - `seq_no BIGINT NOT NULL` *(monotonic per audit_run or global sequence for tamper-evident chaining)*
  - `event_type VARCHAR(64) NOT NULL` (e.g., `INGESTED`, `PII_REDACTED`, `DETERMINISTIC_DONE`, `LLM_DETECT_DONE`, `VERIFIER_DONE`, `REVIEW_CREATED`, `REVIEW_RESOLVED`, `FAILED`, `DLQ_MOVED`, `SUPERSEDED`)
  - `stage VARCHAR(32) NOT NULL`
  - `actor_type VARCHAR(24) NOT NULL CHECK (actor_type IN ('API', 'WORKER', 'REAPER', 'REVIEWER', 'SYSTEM'))`
  - `actor_id VARCHAR(128) NOT NULL`
  - `idempotency_token VARCHAR(128) NULL`
  - `payload JSONB NOT NULL DEFAULT '{}'::jsonb` *(sanitized timings, rule counts, model latencies—zero raw PII)*
  - `prev_event_hash CHAR(64) NOT NULL`
  - `event_hash CHAR(64) NOT NULL` *(SHA-256 of `prev_event_hash || tenant_id || audit_run_id || event_type || payload || created_at`)*
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Constraints & Indexes:**
  - `UNIQUE (audit_run_id, idempotency_token)`
  - `FOREIGN KEY (tenant_id, audit_run_id) REFERENCES audit_runs(tenant_id, id)`
  - `INDEX idx_events_audit_seq ON processing_events(audit_run_id, created_at ASC, seq_no ASC)`
  - `INDEX idx_events_tenant_type ON processing_events(tenant_id, event_type, created_at DESC)`

### 3.12 Additional Tables Added in Migrations `0006`–`0009` (`idempotency_records`, Identity, Outbox & Semantic/Review Audit Tables)
- **`idempotency_records` (`0001`, RLS):** `(tenant_id, endpoint, idempotency_key)` primary key, `request_hash`, `status_code`, `response_body`, `expires_at`.
- **Phase 2 Identity & Auth (`0006_identity_auth`):**
  - `users` *(global user directory, no `tenant_id`; `voxguard_app` has `SELECT, INSERT, UPDATE`, zero `DELETE`)*: Argon2id `password_hash`, `token_version` (for global logout revocation), `is_active`.
  - `tenant_memberships` *(RLS)*: Composite FK `(tenant_id, user_id)`, RBAC `role` (`TENANT_ADMIN`, `AUDITOR`, `REVIEWER`, `READ_ONLY_OPERATOR`, `INGEST_SERVICE`), `status`, immutable-key trigger.
  - `refresh_tokens` *(RLS)*: `token_hash` (HMAC-SHA256), `token_family_id`, `replaced_by_id`, single-use rotation & replay revocation (`revoked_reason`).
  - `api_keys` *(RLS)*: `key_prefix` + `key_hash` (`HMAC-SHA256`), `role` (`INGEST_SERVICE` | `READ_ONLY_OPERATOR`), `status`, `expires_at`.
- **Phase 3 Transactional Outbox (`0007_ingestion_outbox`):**
  - `audit_outbox` *(RLS)*: Dedicated durable outbox (`audit_run_id`, `task_name`, `status` IN `PENDING|DISPATCHED|DEAD_LETTER`, `dispatch_attempts`, `available_at` populated via DB `server_default=now()` to prevent host-vs-PostgreSQL clock skew).
- **Phase 4 Semantic Evaluations, Immutable Candidates & Review History (`0008_semantic_and_reviews`, `0009_semantic_hardening`):**
  - `semantic_evaluations` *(RLS)*: `selected_for_semantic`, `selection_reason`, `configured_sample_rate`, `provider_name`, `model_name`, `model_version`, `verifier_provider_name`, `verifier_model_name`, `verifier_model_version`, `verification_mode`, `verifier_independence_level`, `is_cross_provider`, `prompt_version`, token counts, `estimated_cost_usd`, `execution_duration_ms`, `failure_status`.
  - `semantic_candidates` *(RLS, immutable)*: Raw LLM candidate spans/scores, `evidence_verified`, `evidence_failure_reason`, `verifier_decision`, `verifier_confidence`, `verifier_reason`, `disagreement_reason`, `final_status`, `persisted_violation_id` (`CHECK (final_status = 'CONFIRMED_VIOLATION' OR persisted_violation_id IS NULL)`).
  - `human_review_events` *(RLS, append-only)*: Immutable `CREATED`, `CLAIMED`, `CLAIM_EXPIRED`, `ESCALATED`, `RESOLVED` audit trail per `human_review_id`.

---

## 4. PostgreSQL Row-Level Security (RLS) Policy Template

Applied to **all 18 tenant-scoped tables** (`agents`, `conversations`, `transcript_revisions`, `policies`, `policy_versions`, `audit_runs`, `violations`, `evidence_segments`, `human_reviews`, `processing_events`, `idempotency_records`, `tenant_memberships`, `refresh_tokens`, `api_keys`, `audit_outbox`, `semantic_evaluations`, `semantic_candidates`, `human_review_events` — completing all `20` tables alongside root `tenants` and `users`):

```sql
ALTER TABLE audit_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_runs FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_policy ON audit_runs
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
```

- **Fail-Closed Default:** If `app.current_tenant_id` is unset or empty, `NULLIF(..., '')` yields `NULL`, and `tenant_id = NULL` evaluates to `UNKNOWN` (falsy), returning 0 rows and rejecting writes.
- **Worker Execution:** Celery workers receive `(tenant_id, audit_run_id)` in the task message and set `SET LOCAL app.current_tenant_id = :tenant_id` inside every database transaction block.
- **Cross-Tenant Reaper (`SECURITY DEFINER` Functions):** Instead of a separate `BYPASSRLS` database user, migrations `0007` and `0009` define owner-executed `SECURITY DEFINER` functions (`voxguard_fetch_due_outbox_jobs`, `voxguard_fetch_expired_audit_leases`, `voxguard_fetch_expired_review_claims`) callable by `voxguard_app` that return only `(tenant_id, id)` metadata so Celery Beat (`reconcile_outbox_and_leases`) can subsequently open each item inside its own transaction-scoped `SET LOCAL app.current_tenant_id`. (`voxguard_demote_prior_latest_revisions` in `0007` similarly enforces strict tenant-context matching while rotating `is_latest` without granting `UPDATE` on `transcript_revisions`.)

### 4.1 Concurrency & Serialization Strategy for Deferred Cross-Table Invariants

Phase 1 migrations (`0003`–`0005`) enforce cross-table consistency via `DEFERRABLE INITIALLY DEFERRED` constraint triggers across `audit_runs`, `violations`, `human_reviews`, and `processing_events`:
- `audit_runs.violation_count == COUNT(violations.id)`
- Any `CRITICAL` violation forces `overall_severity = 'CRITICAL'`, `is_safe_verified = FALSE`, and review escalation
- `audit_runs.review_status = 'RESOLVED'` <-> `RESOLVED` `human_reviews` + matching `REVIEW_RESOLVED` `processing_events` row, with zero remaining `PENDING`/`CLAIMED` reviews

**MVCC Concurrency Hazard (Write Skew under `READ COMMITTED`):**
Because deferred triggers execute at `COMMIT` using PostgreSQL's `READ COMMITTED` snapshot, two unserialized concurrent transactions on the same `audit_run_id` can observe each other's pre-commit state and cause write skew:
1. **Resolution vs. New Review:** Transaction `T1` resolves the last `human_review` and sets `audit_runs.review_status = 'RESOLVED'`, while `T2` concurrently inserts a new `PENDING` `human_reviews` row before `T1` commits. Both triggers read committed snapshots prior to the peer's commit and could both succeed, leaving a `PENDING` review attached to a `RESOLVED` run.
2. **Concurrent Violation Inserts:** Two worker retries or stages concurrently inserting rows into `violations` and updating `audit_runs.violation_count` can miscount or collide on aggregate counters.

**Mandatory Serialization Strategy (Parent-First Pessimistic Locking):**
- Every write transaction mutating `audit_runs`, `violations`, `human_reviews`, or `processing_events` for an `audit_run_id` MUST first acquire a row-level exclusive lock on the parent `audit_runs` row via `lock_audit_run_sync` / `lock_audit_run_async` (`SELECT id FROM audit_runs WHERE id = :audit_run_id FOR UPDATE`) inside its tenant-RLS transaction.
- **Canonical Lock Acquisition Order:** `audit_runs` (`FOR UPDATE`) -> `violations` -> `human_reviews` -> `processing_events`.
- **Why This Works:** Holding the parent `audit_runs` row lock until `COMMIT` forces any second writer on the same `audit_run_id` to wait until the first writer commits. When the second writer resumes, `READ COMMITTED` acquires a fresh snapshot containing the first writer's committed state, guaranteeing deterministic evaluation of deferred triggers without global table locks or `SERIALIZABLE` retry overhead on unrelated calls.

---

## 5. Partitioning & Retention Strategy (Baseline -> 10x Scale)

- At **100k calls/day**, `audit_runs` = 3M rows/month, `processing_events` = ~18M rows/month, `evidence_segments` = ~1.5M–3M rows/month. PostgreSQL handles this comfortably in standard tables with partial indexes.
- At **10x stress (1M calls/day = 30M `audit_runs`/month, 180M `processing_events`/month)**:
  - Range-partition `processing_events`, `audit_runs`, and `transcript_revisions` monthly by `created_at` (including `created_at` in partition PK/unique keys where needed) to enable instant `DROP TABLE` / detach archival to object storage (S3/MinIO) after the tenant retention window (e.g., 90 days hot in PostgreSQL, 1–7 years cold archived).
