# VoxGuard — REST & BFF API Contracts

> **FastAPI Base Path:** `/api/v1` (Port `8000`) | **Next.js BFF Session Routes:** `/api/session/*` (Port `3000`)
> **Content-Type:** `application/json`
> **Error Standard:** RFC 9457 / RFC 7807 (`application/problem+json`)
> **Auth:** `Authorization: Bearer <token>` (Operator JWT) or `X-API-Key: <tenant_api_key>` (Service-to-Service / Read-Only M2M)

---

## 1. Cross-Cutting API Conventions

### 1.1 Authentication, CORS & Tenant Scoping
- **Never trust client-supplied `tenant_id` in request bodies/query params.** `tenant_id` is derived exclusively from verified API key or JWT claims (`tid`), then injected into the request context and PostgreSQL `SET LOCAL app.current_tenant_id`.
- **RBAC Roles (5 Implemented Roles in `modules/identity/rbac.py`):**
  - `TENANT_ADMIN`: Full tenant permissions including `tenant:users:*`, `tenant:api_keys:*`, policy/agent writes, ingestion, audit reads, and review mutations.
  - `AUDITOR`: `agents:write`, `policies:write`, `policies:publish`, `audit_runs:reaudit`, and read access across conversations, audits, reviews, and summaries (no user/API-key provisioning or review mutations).
  - `REVIEWER`: `reviews:read`, `reviews:claim`, `reviews:resolve`, plus conversation/audit/policy read access (JWT-only for review routes).
  - `READ_ONLY_OPERATOR`: Read-only access to identity, agents, policies, conversations, audits, reviews, and analytics (`USER_JWT` or `API_KEY`).
  - `INGEST_SERVICE`: Machine-to-machine `conversations:ingest`, `audit_runs:read`, `agents:read`, and `identity:read` (`API_KEY` assignable role alongside `READ_ONLY_OPERATOR`).
- **Explicit FastAPI CORS Policy (`main.py`):** Configured via `VOXGUARD_CORS_ORIGINS` (default `http://localhost:3000,http://127.0.0.1:3000`, wildcard `*` rejected at startup), `allow_credentials=False`, `allow_methods=["GET", "POST", "PATCH", "OPTIONS"]`, `allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-API-Key"]`, and `expose_headers=["X-Idempotency-Replayed"]`.

### 1.2 Idempotency Semantics
Transcript ingestion (`POST /api/v1/transcripts`) requires the `Idempotency-Key` HTTP header (`1..128` printable ASCII chars):
- **First request:** Executes atomically with a transaction advisory lock, persists `(tenant_id, endpoint, idempotency_key, request_hash, status_code, response_body)` in `idempotency_records`, returns `202 Accepted` with `X-Idempotency-Replayed: false`.
- **Duplicate request (same key + identical canonical SHA-256 `request_hash`):** Replays stored payload with `X-Idempotency-Replayed: true`.
- **Key reuse with different payload:** Returns `409 Conflict`.

### 1.3 Pagination (Bounded `limit` / `offset`)
Audit and review list endpoints (`GET /api/v1/audits`, `GET /api/v1/reviews`) use deterministic SQL ordering paired with **bounded `limit`/`offset` pagination**:
- `GET /api/v1/audits`: `limit` (`1..100`, default `25`), `offset` (`0..10000`, default `0`), returning `{ "items": [...], "total": <int>, "limit": <int>, "offset": <int> }`.
- `GET /api/v1/reviews`: `limit` (`1..200`, default `50`), `offset` (`>= 0`, default `0`), returning `{ "items": [...], "total": <int>, "limit": <int>, "offset": <int> }`.
*(Note: Base64 keyset cursor pagination from early design notes was deferred in favor of bounded offset pagination for MVP.)*

### 1.4 Standard Error Format (`application/problem+json`)
```json
{
  "type": "https://voxguard.dev/errors/validation-error",
  "title": "Request Validation Failed",
  "status": 422,
  "detail": "turns[1].end_ms must be greater than or equal to start_ms",
  "instance": "/api/v1/transcripts",
  "trace_id": "0193c8a1-7b20-7d10-9a11-3c4d5e6f7a8b",
  "errors": [
    {
      "field": "turns[1].end_ms",
      "code": "INVALID_TIMESTAMP_RANGE",
      "message": "end_ms (1200) < start_ms (1500)"
    }
  ]
}
```
Standard HTTP status codes: `200`, `201`, `202`, `400`, `401`, `403`, `404` *(returned for both missing and cross-tenant IDs under PostgreSQL RLS to prevent resource enumeration)*, `409`, `422`, `503`.

---

## 2. Implemented Endpoint Reference

### 2.1 Identity, Session & Tenant Administration (`/api/v1/auth` + Next.js BFF `/api/session`)
- `POST /api/v1/auth/login` — Verifies Argon2id password + HMAC pepper, binds active tenant membership (`email`, `password`, optional `tenant_slug`), returns short-lived Bearer JWT + rotating refresh token + `PrincipalProfile`.
- `POST /api/v1/auth/refresh` — Atomically rotates single-use refresh token (`RefreshToken`); revokes token family on replay detection.
- `POST /api/v1/auth/logout` (`IDENTITY_READ`, `allow_api_key=False`) — Revokes current refresh token family or all active user sessions (`all_sessions=true` bumps `token_version`).
- `GET /api/v1/auth/me` (`IDENTITY_READ`, `allow_api_key=True`) — Returns current resolved `PrincipalProfile`.
- `GET /api/v1/auth/users` (`TENANT_USERS_READ`, JWT) / `POST /api/v1/auth/users` (`TENANT_USERS_MANAGE`, JWT, `201`) / `PATCH /api/v1/auth/users/{user_id}` (`TENANT_USERS_MANAGE`, JWT) — Manage tenant memberships under RLS (`TENANT_ADMIN` only).
- `GET /api/v1/auth/api-keys` (`TENANT_API_KEYS_READ`, JWT) / `POST /api/v1/auth/api-keys` (`TENANT_API_KEYS_MANAGE`, JWT, `201`) / `POST /api/v1/auth/api-keys/{key_id}/revoke` (`TENANT_API_KEYS_MANAGE`, JWT) — Provision and revoke scoped M2M API keys (`INGEST_SERVICE` / `READ_ONLY_OPERATOR`).
- **Next.js BFF Session Proxy (`src/web/src/app/api/session/*`):**
  - `POST /api/session/login`, `POST /api/session/refresh`, `POST /api/session/logout` enforce strict same-origin validation (`isTrustedSameOrigin`), hold refresh tokens solely inside `HttpOnly`, `SameSite=Lax`, `Path=/api/session` cookies (`Secure` when HTTPS), and return short-lived access JWTs to browser memory only.

### 2.2 Transcript Ingestion & Retrieval (`/api/v1/transcripts`)
- `POST /api/v1/transcripts` (`CONVERSATIONS_INGEST`, `allow_api_key=True`, `202 Accepted`)
  - **Required Header:** `Idempotency-Key` (`1..128` printable ASCII chars).
  - Auto-provisions unknown tenant `Agent` records and default published `voxguard-core-safety` policy version if omitted, validates speaker IDs, canonical speaker roles, millisecond chronological ordering (`0 <= start_ms <= end_ms`, monotonic `start_ms`), and contiguous `turn_index`, normalizes NFKC text, redacts supported PII (`CARD` w/ Luhn, `AADHAAR` w/ Verhoeff, `SSN`, `PAN`, `EMAIL`, `PHONE`, `SECRET`), freezes immutable `transcript_revisions`, persists `audit_runs` + hash-chained `processing_events` + `audit_outbox` atomically, and dispatches `voxguard.audit.deterministic` after PostgreSQL commit (`X-Idempotency-Replayed`).
- `GET /api/v1/transcripts/{transcript_id}` (`CONVERSATIONS_READ`, `allow_api_key=False`)
  - Retrieves the frozen redacted transcript revision (`turns_redacted`, `pii_redaction_summary`, `content_hash`, metadata) under strict tenant RLS (`404` on cross-tenant/missing).

### 2.3 Audit Runs, Summary & Semantic Findings (`/api/v1/audits`)
- `GET /api/v1/audits` (`AUDIT_RUNS_READ`, `allow_api_key=True`) — Paginated, deterministically ordered audit explorer supporting filters (`status`, `verification_scope`, `semantic_status`, `review_status`, `overall_severity`, `search`, `limit`, `offset`) under PostgreSQL RLS.
- `GET /api/v1/audits/summary` (`AUDIT_RUNS_READ` + `ANALYTICS_READ`, `allow_api_key=True`) — Registered before `/{audit_run_id}`; aggregates tenant KPIs explicitly separating `fully_verified_count`, `partially_verified_count`, `deterministic_only_count`, `fallback_mode_count`, `review_required_count`, `in_progress_count`, `failed_count`, `critical_audits_count`, `critical_violations_count`, `pending_reviews_count`, `claimed_reviews_count`, distribution maps, and `recent_critical_audits`.
- `GET /api/v1/audits/{audit_run_id}` (`AUDIT_RUNS_READ`, `allow_api_key=True`) — Detailed audit run state, completeness flags (`verification_scope`, `semantic_status`, `is_safe_verified`, `is_fallback_mode`, `failure_code`), grounded `violations`, and hash-chained `processing_events`.
- `GET /api/v1/audits/{audit_run_id}/violations` (`AUDIT_RUNS_READ`, `allow_api_key=True`) — Grounded violations and exact `evidence_segments` (`turn_index`, `char_start`, `char_end`, `excerpt_redacted`, `excerpt_hash`).
- `GET /api/v1/audits/{audit_run_id}/semantic-findings` (`AUDIT_RUNS_READ`, `allow_api_key=True`) — Stage 2 semantic telemetry (`semantic_evaluations` selection reason, sample rate, provider/model/tokens/cost/latency/failure status, `verifier_independence_level`, `is_cross_provider`) and append-only `semantic_candidates` claims, evidence verification results, and independent verifier dispositions.

### 2.4 Human Review (HITL) Endpoints (`/api/v1/reviews`, Operator JWT Only)
All review routes enforce `allow_api_key=False`:
- `GET /api/v1/reviews` (`REVIEWS_READ`) — List tenant reviews ordered by `(priority DESC, created_at ASC)`, filterable by `status` and `trigger_reason`, paginated via `limit`/`offset`.
- `GET /api/v1/reviews/{review_id}` (`REVIEWS_READ`) — Detailed review ticket with associated `audit_run` summary, grounded `violations`, `semantic_evaluation`, `semantic_candidates`, and append-only `review_events` timeline.
- `POST /api/v1/reviews/{review_id}/claim` (`REVIEWS_CLAIM`) — Atomically acquires a 15-minute lease (`CLAIMED`) under `audit_runs` + review row locks (`409 Conflict` if actively claimed or resolved).
- `POST /api/v1/reviews/{review_id}/escalate` (`REVIEWS_CLAIM`) — Escalates priority to `100`, sets status `PENDING`, keeps `audit_run.status = 'REVIEW_REQUIRED'`, and appends `ESCALATED` + `REVIEW_ESCALATED` events.
- `POST /api/v1/reviews/{review_id}/resolve` (`REVIEWS_RESOLVE`) — Submits adjudication (`CONFIRMED`, `FALSE_POSITIVE`, `SEVERITY_OVERRIDDEN`) + mandatory `notes`, updates `audit_runs.review_status = 'RESOLVED'` + settled run status, and writes hash-chained `REVIEW_RESOLVED` event.

#### `POST /api/v1/reviews/{review_id}/resolve` Request
```json
{
  "decision": "FALSE_POSITIVE",
  "override_severity": null,
  "notes": "Caller had already completed OTP verification in turn 1 via DTMF system tag."
}
```

### 2.5 Operations & Observability Endpoints
- `GET /healthz` — Liveness probe (`200 OK` returning `{ "status": "ok", "version": "0.1.0" }`).
- `GET /readyz` — Readiness probe (verifies PostgreSQL `SELECT 1` and Redis `PING`; returns `503` if degraded).
- `GET /metrics` — Prometheus exposition format (`prometheus_client.generate_latest()` standard Python/process metrics in MVP; custom application counters are not currently instrumented).

---

## 3. Deferred / Non-Implemented Specification Routes

The following routes appeared in early architecture drafts and are **not implemented** in the current release:
- `POST /api/v1/agents`, `GET /api/v1/agents`: Deferred (`POST /api/v1/transcripts` auto-provisions tenant `Agent` records by `external_agent_id` + `environment`).
- `POST /api/v1/policies`, `POST /api/v1/policies/{policy_id}/versions`, `publish`, `GET /api/v1/policies`: Deferred (`modules/policies` is a package stub; ingestion provisions/resolves `voxguard-core-safety` v`1.0.0` automatically, while `validate_regex_safety` and `PolicyRulesSpec` validators live in `modules/pipeline/deterministic/rules.py`).
- `POST /api/v1/conversations:ingest`: Replaced by implemented `POST /api/v1/transcripts`.
- `POST /api/v1/audit-runs/{id}/retry`: Deferred (recovery and retry sweeps execute automatically every `15s` via Celery Beat `reconcile_outbox_and_leases`).
- `GET /api/v1/analytics/summary`: Replaced by implemented `GET /api/v1/audits/summary`.
