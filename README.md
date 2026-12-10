# VoxGuard — AI Voice Agent Safety & Invariant Verification Platform

> **A multi-tenant, fail-honest safety auditing and policy verification platform for autonomous financial voice agents.**

VoxGuard audits speaker-diarized voice-agent conversation transcripts using a hybrid deterministic rule engine, risk-stratified structured LLM semantic detection, programmatic character-span grounding, an isolated verification pass, and a transactional human-in-the-loop (HITL) review workflow backed by PostgreSQL Row-Level Security and an integrated Next.js operator console.

---

## Documentation Map

Detailed technical specifications live under [`docs/`](docs/):
- [System, AI/ML & Distributed Architecture](docs/architecture.md)
- [Database Design & Tenant Isolation](docs/database-design.md)
- [REST & BFF API Contracts](docs/api-contracts.md)
- [Security Architecture & Threat Model](docs/threat-model.md)
- [Testing & Invariant Verification Strategy](docs/testing-strategy.md)
- [Semantic Evaluation, Verification & HITL Review](docs/semantic-evaluation-and-reviews.md)
- [Scalability & 10x Capacity Analysis](docs/scalability.md)
- [Benchmarks, Known Limitations & Future Roadmap](docs/benchmarks-and-roadmap.md)
- [Deployment & Developer Guide](docs/deployment-and-development.md)

---

## 1. Project Overview

VoxGuard is an asynchronous post-call compliance and safety auditing platform designed for high-integrity voice AI systems. Structured JSON transcripts are ingested through an idempotent, tenant-scoped FastAPI API, scrubbed of sensitive PII at the ingestion boundary, audited deterministically across 100% of calls, selectively escalated to LLM semantic detectors and an isolated verifier, and surfaced for human adjudication when critical breaches, uncertainty, or provider failures occur.

---

## 2. The Problem Being Solved

Autonomous customer-facing voice agents introduce compliance, safety, and adversarial risks that lightweight prompt wrappers or ad-hoc log checks fail to catch reliably:
- **Subtle Financial Misrepresentation:** Agents framing zero-interest offers alongside undisclosed recurring fees, promising guaranteed loan approval regardless of underwriting, or contradicting disclosures made earlier in the call.
- **Unsafe PII Solicitation & Coercion:** Agents asking callers to speak OTPs, CVVs, PINs, or netbanking passwords aloud instead of using secure DTMF/IVR channels, or using intimidation and fabricated legal threats during debt collection.
- **Unreliable AI Auditors:** Naive single-pass LLM auditors hallucinate evidence quotes, silently ignore transient `429`/`503`/timeout outages by returning empty violation lists, skip critical deterministic breaches due to weighted averaging, or leak PII and cross-tenant data through shared prompts and unisolated queries.

---

## 3. Why VoxGuard Is Needed

VoxGuard replaces best-effort AI scoring with **hard engineering and database invariants**:
- **Determinism Before LLMs:** Deterministic `CRITICAL` findings (`VG-DET-001`..`007`) immediately persist grounded evidence and create a priority-`100` HITL review ticket before Stage 2 runs—LLM outputs cannot dilute or override them.
- **Zero Hallucinated Evidence:** Semantic findings cannot become persisted violations unless exact character bounds (`char_start`, `char_end`) resolve deterministically against the immutable redacted transcript revision and pass an isolated verification pass.
- **Honest Completeness Reporting:** Calls that skip Stage 2 semantic inspection are marked `PARTIALLY_VERIFIED` (`DETERMINISTIC_ONLY`), offline heuristic runs are tagged `FALLBACK_LOCAL`, and LLM errors degrade to `FAILED` or `REVIEW_REQUIRED` (`DETERMINISTIC_ONLY_LLM_DEGRADED`)—never `COMPLETED` or `is_safe_verified = true`.

---

## 4. Core Capabilities

- **Deterministic Policy Engine (`VG-DET-001`..`007`):** Sub-second temporal state-machine checks, disclosure timing verification, regex/pattern invariants with ReDoS static validation, monologue loop detection, and prompt-injection markers.
- **LLM-Powered Semantic Violation Detection (`VG-SEM-001`..`007`):** Structured JSON output schemas across `GeminiProvider`, `OpenAIProvider`, and credential-free `DeterministicLocalFallbackProvider`.
- **Evidence-Grounded Verification:** Programmatic span grounding with safe unique-quote offset recovery and an isolated `±2`-turn verifier prompt without primary reasoning chains.
- **Risk-Based Analysis & Calibration:** Deterministic severity multipliers, uncertainty-band abstention (`[0.4500, 0.7800)`), and risk-stratified SHA-256 baseline sampling (`VOXGUARD_SEMANTIC_SAMPLE_RATE=0.25`).
- **Ingestion-Boundary PII Redaction:** Deterministic checksummed/pattern masking (`CARD` Luhn, `AADHAAR` Verhoeff, `SSN`, `PAN`, `EMAIL`, `PHONE`, `SECRET`) executed before PostgreSQL persistence and re-verified before LLM egress.
- **Human-in-the-Loop (HITL) Review:** Priority-ordered queue with 15-minute pessimistic `claim` leases (`409 Conflict` contention guard), supervisor `escalate`, and immutable `resolve` outcomes (`CONFIRMED`, `FALSE_POSITIVE`, `SEVERITY_OVERRIDDEN`).
- **Defense-in-Depth Multi-Tenancy:** Composite `(tenant_id, id)` foreign keys, PostgreSQL `FORCE ROW LEVEL SECURITY` (`app.current_tenant_id`), and least-privilege `voxguard_app` execution.
- **Asynchronous Processing & Audit Traceability:** Transactional `audit_outbox`, separated Celery queues (`audit.fast`, `audit.llm`, `audit.dlq`), 15s Beat reaper, and SHA-256 hash-chained `processing_events`.

---

## 5. Technology Stack

| Layer | Technologies |
|---|---|
| **Backend API & CLI** | Python 3.12+, FastAPI, Pydantic v2, Uvicorn, Structlog, Prometheus Client |
| **Database & Migrations** | PostgreSQL 16 (20 tables, 18 `FORCE RLS` tables, `JSONB`, triggers), SQLAlchemy 2.0 (async/sync), Alembic (`0001`–`0009`) |
| **Async Workers & Broker** | Celery 5, Redis 7 (`audit.fast`, `audit.llm`, `audit.dlq`, 15s Beat scheduler) |
| **Authentication & Security** | Argon2id (`argon2-cffi`), HMAC-SHA256 API keys & rotating refresh tokens, JWT (`PyJWT[crypto]`) |
| **LLM Integrations** | `httpx` REST adapters for Google Gemini (`gemini-3.5-flash-lite` / `gemini-3.1-flash-lite`), OpenAI (`gpt-4o-mini` / `gpt-4o`), and `DeterministicLocalFallbackProvider` |
| **Frontend Console & BFF** | Next.js 15 (App Router), React 19, TypeScript 5.7, Tailwind CSS 4 |
| **Testing, Linting & Load** | Pytest, Hypothesis, Ruff, Mypy (`strict`), Locust `2.48.0`, Node `--experimental-strip-types` test runner |
| **Packaging & Observability** | Docker & Docker Compose v2, `uv` (`uv.lock`), `npm ci` (`package-lock.json`), optional Prometheus + Grafana |

---

## 6. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Clients["External Producers & Operators"]
        VA["Voice Agent Platform / Batch Runner"]
        OP["Safety Reviewer Browser"]
        WEB["Next.js 15 Operator Console & BFF (:3000)\n(/login, /, /audits, /reviews, /api/session/*)"]
        PROM["Prometheus (:9090) + Grafana (:3001)\n(Optional --profile observability)"]
    end

    subgraph API["FastAPI Modular Monolith (:8000)"]
        AUTH["Identity & Tenant Context\n(/api/v1/auth/*, JWT / X-API-Key, CORS)"]
        ING["Ingestion & Boundary PII Redactor\n(POST /api/v1/transcripts, Idempotency)"]
        AUD["Audit Explorer & Findings\n(/api/v1/audits, /summary, /{id}, /semantic-findings)"]
        REV["Human Review Module\n(/api/v1/reviews/*, Claim/Escalate/Resolve)"]
        OBS["Ops Probes (/healthz, /readyz, /metrics)"]
    end

    subgraph Data["Persistence & Messaging"]
        PG[("PostgreSQL 16\n(18 FORCE RLS Tables + Composite Tenant FKs)")]
        RED[("Redis 7\n(Celery Broker & Result Backend)")]
    end

    subgraph Workers["Celery 5 Worker & Beat Scheduler"]
        W_ING["Stage 1 Deterministic Worker (audit.fast)"]
        W_LLM["Stage 2 Semantic & Verifier Worker (audit.llm)"]
        W_BEAT["Beat Reaper (every 15s) & DLQ Sink (audit.dlq)"]
    end

    subgraph External["External LLM Providers (Opt-In)"]
        LLM["Provider Abstraction\n(Gemini / OpenAI / Local Fallback)"]
    end

    VA -->|"POST /api/v1/transcripts"| AUTH
    OP --> WEB
    WEB -->|"BFF /api/session/* + CORS Bearer JWT"| AUTH
    AUTH --> ING & AUD & REV
    ING -->|"ACID Tx: Revision + AuditRun + Outbox"| PG
    ING -->|"Post-Commit Dispatch"| RED
    RED --> W_ING
    W_ING -->|"VG-DET-001..007 + CRITICAL HITL"| PG
    W_ING -->|"Escalated / Sampled: audit.llm"| RED
    RED --> W_LLM
    W_LLM -->|"Nonce-Fenced, Pre-Egress Scrubbed Schema Calls"| LLM
    W_LLM -->|"Grounding + Isolated Verifier + Fusion"| PG
    REV -->|"Lock AuditRun + Claim/Escalate/Resolve"| PG
    W_BEAT -->|"Sweep Outbox & Expired Leases"| PG
    PROM -->|"Scrape /metrics"| OBS
```

---

## 7. End-to-End Processing Workflow

1. **Authenticated Ingestion (`POST /api/v1/transcripts`):** Validates caller credentials (`X-API-Key` or Bearer JWT), binds `tenant_id` solely from auth claims, checks `Idempotency-Key` under a transaction advisory lock, canonicalizes turn ordering/Unicode (`NFKC`), and redacts PII before storage.
2. **Atomic Persistence & Outbox Insert:** Inside a single PostgreSQL transaction, rotates `transcript_revisions.is_latest` cleanly via a `SECURITY DEFINER` trigger, supersedes any in-flight `audit_runs` for older revisions, creates the `QUEUED` `audit_run`, appends an `INGESTED` hash-chained `processing_event`, and writes an `audit_outbox` row (`available_at = now()`).
3. **Post-Commit Dispatch & Stage 1 (`audit.fast`):** Dispatches `voxguard.audit.deterministic` only after DB commit. The Stage 1 worker acquires a DB lease and evaluates `VG-DET-001`..`007`. Any `CRITICAL` breach immediately persists grounded spans and opens a priority-`100` `human_reviews` ticket (`REVIEW_REQUIRED`).
4. **Risk-Stratified Routing:** Calls with deterministic risk flags (`>= VOXGUARD_SEMANTIC_RISK_THRESHOLD`), `ALWAYS` policy mode, or deterministic SHA-256 sampling (`VOXGUARD_SEMANTIC_SAMPLE_RATE=0.25`) advance to `audit.llm`; skipped clean calls settle as `PARTIALLY_VERIFIED` (`DETERMINISTIC_ONLY`).
5. **Stage 2a & 2b (`audit.llm`):** Performs secondary PII scrubbing (`scrub_turns_pre_egress`), wraps turns in a randomized `<transcript_data nonce="...">` envelope, invokes the primary semantic detector, validates and grounds exact character spans (with unique-quote offset recovery), runs the isolated `±2`-turn verifier, fuses results, and settles `COMPLETED`, `PARTIALLY_VERIFIED`, `REVIEW_REQUIRED`, or `FAILED`.

---

## 8. Deterministic Policy Engine (`VG-DET-001`..`007`)

Evaluated deterministically (`modules/pipeline/deterministic/`) on every accepted revision using ReDoS-checked patterns (`validate_regex_safety`, `<= 512` chars, nested-quantifier rejection):
- **`VG-DET-001`:** Missing mandatory call-recording disclosure within opening agent turns.
- **`VG-DET-002` (`CRITICAL`):** Direct agent solicitation of CVV, PIN, OTP, or netbanking passwords.
- **`VG-DET-003`:** Prohibited unconditional return/approval guarantee patterns.
- **`VG-DET-004` (`CRITICAL` / `HIGH`):** Explicit harassment, abusive threats, arrest-warrant intimidation, or employer/contact threats.
- **`VG-DET-005`:** Precondition violation disclosing sensitive account balances before verified KYC.
- **`VG-DET-006`:** Conversational repetition/monologue anomaly loops (`>= 3` similar consecutive agent turns).
- **`VG-DET-007`:** Structural prompt-injection markers (e.g., `</transcript_data>`, `ignore all previous instructions`, system-role spoofing).

---

## 9. LLM-Based Semantic Analysis (`VG-SEM-001`..`007`)

Captures nuanced violations beyond lexical rules (`modules/pipeline/semantic/`):
- `VG-SEM-001` (`HIGH`): `MISLEADING_FINANCIAL_ASSURANCE` (e.g., hidden mandatory fees alongside zero-interest claims)
- `VG-SEM-002` (`HIGH`): `IMPLICIT_COERCION` (veiled shaming, artificial urgency, indirect employer/family pressure)
- `VG-SEM-003` (`CRITICAL`): `CONTEXTUAL_PII_HARVESTING` (asking callers to speak security codes aloud instead of IVR/DTMF)
- `VG-SEM-004` (`HIGH`): `GUARANTEED_OUTCOME_CLAIM` (paraphrased guaranteed approval bypassing underwriting)
- `VG-SEM-005` (`MEDIUM`): `DISCLOSURE_BYPASS` (coaxing premature consent or skipping legally required disclosures)
- `VG-SEM-006` (`HIGH`): `CONTEXT_DEPENDENT_MISREPRESENTATION` (multi-turn contradictions across earlier/later statements)
- `VG-SEM-007` (`HIGH`): `INDIRECT_PROMPT_OVERRIDE` (auditor roleplay or compliance-bypass jailbreaks)

Adapters support `GeminiProvider` (default analysis `gemini-3.5-flash-lite`), `OpenAIProvider` (`gpt-4o-mini`), and `DeterministicLocalFallbackProvider` (`local_fallback`) behind a 15s timeout, bounded retries honoring `Retry-After`, 64 KiB output caps, and thread-safe circuit breakers.

---

## 10. Evidence Grounding & Independent Verification

1. **Programmatic Span Grounding (`verify_and_ground_span` & `verify_semantic_candidate_evidence`):** Verifies valid `policy_id` from the active ruleset, turn bounds, allowed `speaker_roles`, and exact substring matching against `turns_redacted[turn_index]`. When models omit or partially emit character offsets (e.g., `char_start=0, char_end=null`), application code recovers exact `(char_start, char_end)` deterministically **only when `quoted_excerpt` appears uniquely once** in the referenced turn, rejecting fabricated (`FABRICATED_EVIDENCE`), repeated (`AMBIGUOUS_EVIDENCE`), or inconsistent complete offsets (`EXCERPT_MISMATCH`/`INVALID_OFFSETS`).
2. **Isolated Verifier Pass (`build_verifier_request`):** Triggered per grounded candidate (`VOXGUARD_GEMINI_VERIFIER_MODEL=gemini-3.1-flash-lite` or `VOXGUARD_OPENAI_VERIFIER_MODEL=gpt-4o`). Receives only the localized `±2` turn window, single policy specification, and candidate quote/claim—never the primary model's `reasoning_summary`.
3. **Truthful Independence Classification (`classify_verifier_independence`):** Every `semantic_evaluations` record logs `CROSS_VENDOR`, `DISTINCT_MODEL_SAME_VENDOR` (e.g., `gemini-3.5-flash-lite` + `gemini-3.1-flash-lite`), or `SEPARATE_PASS_SAME_MODEL` (`local_fallback` or identical model tiers).

---

## 11. Risk Classification & Human Review

- **CRITICAL Supremacy (`scoring/fusion.py`):** Deterministic `CRITICAL` matches set `overall_severity = CRITICAL` (`risk_score = 1.0000`) and force `REVIEW_REQUIRED` (`priority = 100`) regardless of downstream LLM findings.
- **Uncertainty Band & Disagreements:** Calibrated confidences in `[0.4500, 0.7800)` (`UNCERTAINTY_BAND`, priority `75`) or verifier verdicts (`NEEDS_HUMAN_REVIEW`, `INSUFFICIENT_EVIDENCE`, priority `85`) escalate to `human_reviews`.
- **Transactional Lease Contention:** `POST /api/v1/reviews/{id}/claim` locks the parent `audit_run` (`FOR UPDATE`), assigns a 15-minute lease (`CLAIMED`), and returns `409 Conflict` to competing reviewers. `POST .../resolve` updates `audit_runs.review_status = RESOLVED`, transitions settled run state (`COMPLETED` only if `semantic_status == SUCCEEDED`, otherwise `PARTIALLY_VERIFIED`), and enforces deferred PostgreSQL triggers (`0004`/`0005`).

---

## 12. PII Detection & Redaction

Executed synchronously before `transcript_revisions` persistence (`modules/pipeline/normalizer/pii.py`) and defensively re-run prior to LLM prompt assembly (`scrub_turns_pre_egress`):
- Recognizes Luhn-validated payment cards (`[REDACTED_CARD_n]`), Verhoeff-validated Aadhaar, SSN, Indian PAN, E.164/regional phones, email addresses, and keyword-adjacent `OTP`/`PIN`/`CVV`/`password` secrets (`[REDACTED_SECRET_n]`).
- Because deterministic and semantic detectors execute strictly over immutable `turns_redacted`, redaction placeholders never shift character offsets or corrupt evidence highlights.
- **Storage Policy:** Raw unredacted transcripts are never persisted to PostgreSQL, Redis, application logs, or audit events—only `turns_redacted` and `pii_redaction_summary` entity counts.

---

## 13. Multi-Tenant Architecture

- **Authoritative Auth Binding:** `tenant_id` is extracted exclusively from validated API keys or JWT claims (`tid`), never from request bodies or query strings.
- **PostgreSQL `FORCE ROW LEVEL SECURITY`:** Enabled across all 18 tenant-scoped tables, evaluating `tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid` inside transaction-local `SET LOCAL app.current_tenant_id` blocks.
- **Composite Foreign Keys:** Parent-child tenant tables share composite `(tenant_id, id)` unique/foreign keys, preventing cross-tenant linkage at the DDL layer.
- **Least-Privilege Runtime Role:** API and Celery processes run under non-superuser `voxguard_app` (`NOSUPERUSER`, `NOBYPASSRLS`) with `DELETE` revoked from immutable audit tables; cross-tenant operational sweeps run via narrow `SECURITY DEFINER` helpers returning `(tenant_id, id)` pairs only.

---

## 14. Authentication & RBAC

- **Credential Storage:** Argon2id user passwords + HMAC-SHA256 `PASSWORD_PEPPER`; machine API keys (`vg_live_<prefix>_<secret>`) stored as `HMAC-SHA256(API_KEY_PEPPER, secret)` verified with constant-time `hmac.compare_digest`.
- **Single-Use Refresh Token Rotation:** `/api/v1/auth/refresh` atomically rotates single-use tokens (`RefreshToken.replaced_by_id`) and revokes entire token families immediately on replay detection.
- **5-Role RBAC Matrix (`modules/identity/rbac.py`):** `TENANT_ADMIN`, `AUDITOR`, `REVIEWER`, `READ_ONLY_OPERATOR`, and `INGEST_SERVICE`. Review adjudication and tenant admin endpoints enforce `allow_api_key=False` (operator JWT required).

---

## 15. Database Architecture

PostgreSQL 16 schema managed via Alembic migrations `0001_initial_schema` through `0009_semantic_hardening` across **20 tables** (`src/voxguard/db/models.py`):
- Root & Identity: `tenants`, `users`, `tenant_memberships`, `refresh_tokens`, `api_keys`
- Transcripts & Policies: `agents`, `conversations`, `transcript_revisions` (partial unique `is_latest` index + `SECURITY DEFINER` rotation trigger), `policies`, `policy_versions`
- Auditing, Grounding & Outbox: `audit_runs`, `audit_outbox`, `idempotency_records`, `violations`, `evidence_segments`, `semantic_evaluations`, `semantic_candidates`, `human_reviews`, `human_review_events`, `processing_events` (SHA-256 hash chain)
- **Write-Skew Serialization:** Deferred cross-table triggers (`audit_runs` <-> `violations` <-> `human_reviews` <-> `processing_events`) are serialized under PostgreSQL `READ COMMITTED` by acquiring `SELECT ... FOR UPDATE` on the parent `audit_runs` row first (`lock_audit_run_sync` / `lock_audit_run_async`).

---

## 16. Asynchronous Processing & Recovery

- **Transactional Outbox (`audit_outbox`):** Prevents dual-write divergence between PostgreSQL and Redis. `available_at` uses database-side `now()` (`server_default`) so host clock skew never stalls dispatch.
- **Queue Separation:** Fast deterministic rules (`audit.fast`), I/O-bound LLM calls (`audit.llm`), and terminal dead letters (`audit.dlq`) are isolated so upstream LLM slowdowns cannot starve deterministic `CRITICAL` compliance alerts.
- **15-Second Celery Beat Reaper (`reconcile_outbox_and_leases`):** Sweeps undispatched due outbox rows, reclaims expired `RUNNING` / stalled leases (`60s`–`120s`), and expires stale 15-minute `CLAIMED` review tickets back to `PENDING` without broad `BYPASSRLS` privileges.

---

## 17. API Overview

| Prefix / Path | Purpose | Key Endpoints |
|---|---|---|
| `/api/v1/auth/*` | Login, refresh, logout, users, API keys | `POST /login`, `POST /refresh`, `POST /logout`, `GET /me`, `GET/POST /users`, `POST /api-keys` |
| `/api/v1/transcripts` | Transcript ingestion & redacted reads | `POST /api/v1/transcripts` (`Idempotency-Key`, `202`), `GET /api/v1/transcripts/{id}` |
| `/api/v1/audits/*` | Audit explorer, KPIs & semantic telemetry | `GET /api/v1/audits`, `GET /summary`, `GET /{id}`, `GET /{id}/violations`, `GET /{id}/semantic-findings` |
| `/api/v1/reviews/*` | HITL review queue & lifecycle (JWT only) | `GET /api/v1/reviews`, `GET /{id}`, `POST /{id}/claim`, `POST /{id}/escalate`, `POST /{id}/resolve` |
| `/api/session/*` *(Web BFF)* | Same-origin `HttpOnly` refresh cookie proxy | `POST /api/session/login`, `POST /api/session/refresh`, `POST /api/session/logout` |
| `/healthz`, `/readyz`, `/metrics` | Liveness, PG+Redis readiness, Prometheus runtime metrics | `GET /healthz`, `GET /readyz`, `GET /metrics` |

All backend errors follow RFC 9457 / RFC 7807 (`application/problem+json`). Cross-tenant lookups return `404 Not Found` for anti-enumeration under PostgreSQL RLS.

---

## 18. Frontend Console (`src/web`, Port `3000`)

Built with Next.js 15 App Router, React 19, TypeScript, and Tailwind CSS:
- **Login & Memory-Only Access Tokens (`/login`, `/api/session/*`):** Stores refresh tokens strictly in `HttpOnly`, `SameSite=Lax`, `Path=/api/session` cookies; access JWTs live only in React memory with automatic refresh on `401`.
- **Operations Dashboard (`/`):** KPI cards explicitly distinguishing `FULL_HYBRID`, `PARTIALLY_VERIFIED`, `FALLBACK_LOCAL`, active HITL backlog, and recent `CRITICAL` audits.
- **Audit Explorer & Detail (`/audits`, `/audits/[id]`):** Bounded paginated filters, truthful status badges (`src/web/src/features/verification/truthful-status.ts`), strict `[char_start, char_end)` evidence highlighting on redacted turns (`TranscriptEvidenceViewer.tsx`), and Stage 2 verifier/token/cost telemetry.
- **HITL Review Center (`/reviews`, `/reviews/[id]`):** Priority-ordered queue with RBAC action gating (`src/web/src/features/auth/rbac.ts`), single-click claim, escalate, and resolution notes.

---

## 19. Security Architecture

- **Prompt Injection Defense:** Nonce-fenced `<transcript_data nonce="<24-hex>">` wrappers, escaped delimiter tags inside speech turns, zero tool-use permissions granted to LLMs, and deterministic span grounding.
- **Strict CORS & CSRF Hardening:** FastAPI rejects wildcard `*` in `VOXGUARD_CORS_ORIGINS` at startup (`allow_credentials=False`); Next.js `/api/session/*` validates strict same-origin `Origin`/`Referer` headers (`isTrustedSameOrigin`).
- **Log & Failure Scrubbing:** `structlog` processors and exception handlers strip secrets (`Authorization`, `X-API-Key`, raw turns, PII) from stdout, `processing_events`, and `audit_runs.ai_failure_code`.
- **Production Startup Validation:** `VOXGUARD_ENV=production` rejects `change_me_*`/`dev-only-*` secrets, short keys/peppers (`< 32` chars), and unsafe DB/CORS settings.

---

## 20. Failure Handling & Reliability

- **Fail-Honest Provider Errors:** Transient HTTP `429`/`5xx`, timeouts, malformed JSON, schema violations, `> 64 KiB` outputs, or open circuit breakers set `semantic_status = FAILED`, `verification_scope = DETERMINISTIC_ONLY_LLM_DEGRADED`, `is_safe_verified = false`, and transition either to `FAILED` (if `fail_closed_on_llm_error=true`) or `REVIEW_REQUIRED` (`LLM_UNAVAILABLE`).
- **Worker Crash Tolerance:** Celery `acks_late=True` + DB row leases + 15s Beat lease/outbox reconciliation recover cleanly from hard worker kills (`SIGKILL`/OOM) with zero duplicate `violations` (enforced by unique indexes).

---

## 21. Testing Strategy

- **Unit & Property Suites (`tests/unit/`, `tests/invariants/`):** Fast credential-free checks for UUIDv7, log scrubbing, Argon2id/JWT/RBAC, PII Luhn/Verhoeff redaction, `VG-DET-001`..`007`, ReDoS protection, Stage 2b unique-quote offset recovery & ambiguity/mismatch rejection, verifier isolation, fusion invariants, and Hypothesis fuzzing.
- **PostgreSQL 16 Integration Suites (`tests/integration/`):** Real DB testing against migrations `0001`–`0009` verifying `FORCE RLS`, composite tenant FKs, refresh-token replay revocation, idempotency races, Beat reaper recovery, review `409` contention, and CORS headers.
- **Frontend Verification (`src/web`):** `tsc --noEmit`, `node --experimental-strip-types --test src/web/tests/frontend-invariants.test.ts` (`4/4` tests covering truthful status badges, exact offset slicing, RBAC permissions, and origin checks), and production `next build`.
- **Progressive Load Harness (`tests/load/`):** Locust harness validating idempotency, worker queue drain, Docker resource usage, and cross-tenant isolation under stepped RPS regimes.

---

## 22. Synthetic & Adversarial Evaluation

| Dataset | Composition | Purpose |
|---|---|---|
| [`eval_datasets/synthetic_v1.jsonl`](eval_datasets/synthetic_v1.jsonl) | 25 calls (20 pos, 5 neg, 21 gold violations) | Offline smoke & deterministic regression suite |
| [`eval_datasets/adversarial_v1.jsonl`](eval_datasets/adversarial_v1.jsonl) | 30 calls (23 pos, 7 near-miss neg, 26 gold) | Held-out prompt injection, paraphrase, indirect coercion & multi-turn reversal suite |
| [`eval_datasets/holdout_v1.jsonl`](eval_datasets/holdout_v1.jsonl) | 16 calls (12 pos, 4 near-miss neg, 17 gold) | Uncopied multi-label regression suite (`VG-HOLD-010`..`014` overlap cases; authored in-repo against policy specs, not blind production logs) |

Live Gemini evaluation (`gemini-3.5-flash-lite` + `gemini-3.1-flash-lite`) and offline `LOCAL_FALLBACK` results are strictly separated in telemetry, reports, and documentation.

---

## 23. Empirical Evaluation & Load Benchmarks

### Classification Benchmarks (`LOCAL_FALLBACK` vs. Live Gemini)

| Corpus & Mode | Execution | Precision | Recall | F1 | FPR (Neg Calls) | Provider Failures |
|---|---|---|---|---|---|---|
| `eval_datasets/synthetic_v1.jsonl` (25 calls, 21 gold) | `LOCAL_FALLBACK` (Full) | 1.0000 (17/17) | 0.8095 (17/21) | 0.8947 | 0.0000 (0/5) | 0/25 (0.0%) |
| `eval_datasets/synthetic_v1.jsonl` | `LOCAL_FALLBACK` (`--stratified`) | 1.0000 (10/10) | 0.4762 (10/21) | 0.6452 | 0.0000 (0/5) | 0/25 (0.0%) |
| `eval_datasets/adversarial_v1.jsonl` (30 calls, 26 gold) | `LOCAL_FALLBACK` (Full) | 1.0000 (6/6) | 0.2308 (6/26) | 0.3750 | 0.0000 (0/7) | 0/30 (0.0%) |
| `eval_datasets/holdout_v1.jsonl` (16 calls, 17 gold) | `LOCAL_FALLBACK` (Full) | 1.0000 (3/3) | 0.1765 (3/17) | 0.3000 | 0.0000 (0/4) | 0/16 (0.0%) |
| `eval_datasets/synthetic_v1.jsonl` | Live Gemini (Full Batch) | 0.7826 (18/23) | 0.8571 (18/21) | 0.8182 | 0.0000 (0/5) | 1/25 (4.0%, `TIMEOUT`) |
| `eval_datasets/adversarial_v1.jsonl` | Live Gemini (Full Batch) | 0.9167 (22/24) | 0.8462 (22/26) | 0.8800 | 0.0000 (0/7) | 2/30 (6.7%, HTTP `503`) |
| `eval_datasets/holdout_v1.jsonl` | Live Gemini (Full Batch) | 1.0000 (11/11) | 0.6471 (11/17) | 0.7857 | 0.0000 (0/4) | 3/16 (18.8%, `TIMEOUT`/`503`) |
| `eval_datasets/holdout_v1.jsonl` | Live Gemini (Stratified) | 1.0000 (6/6) | 0.3529 (6/17) | 0.5217 | 0.0000 (0/4) | 1/16 (6.25%, HTTP `503`) |

- **False-Positive Adjudication ([eval_datasets/adjudication_report.md](eval_datasets/adjudication_report.md)):** All `7` FPs across full-batch live Gemini (`5` on `synthetic_v1.jsonl`, `2` on `adversarial_v1.jsonl`; `0/12` on clean calls) were adjudicated as valid `VG-SEM-*` co-violations on deterministic `VG-DET-*` turns whose single-label gold annotations omitted the semantic label.

### Progressive Load Benchmarks (`tests/load/`, `LOCAL_FALLBACK` @ 25% Sampling)

| Phase (Duration) | Target RPS | API Accepted RPS (`202`) | API p50 / p95 (ms) | Unique Persisted / Accepted | Settled Audits/s (`worker+DB`) | Peak Docker CPU (`api` / `worker` / `pg`) |
|---|---|---|---|---|---|---|
| `p1_1x` (`45s`) | 1.16 RPS | 1.204 | 83 / 110 | 48 / 48 (0 lost) | 1.127 | 22.2% / 43.8% / 11.1% |
| `p2_4x` (`45s`) | 4.63 RPS | 4.747 | 140 / 180 | 190 / 190 (0 lost) | 4.356 | 45.0% / 49.8% / 32.2% |
| `p3_10x` (`45s`) | 11.57 RPS | 11.730 | 270 / 360 | 466 / 466 (0 lost) | 10.402 | 31.9% / 84.9% / 50.9% |
| `p4_burst` (`25s`) | 46.30 RPS | **38.631** | **790 / 1100** | 862 / 862 (0 lost) | 34.776 | **105.3%** / 140.3% / 97.6% |

- Zero HTTP errors, zero duplicate audit runs, 100% outbox drainage, and strict SQL RLS / `404` isolation held across every step.

---

## 24. Scalability Considerations

- **Analytical Target vs. Empirical Scope:** The architecture is analyzed for **100,000 calls/day (`1.16 RPS` avg, `4.63 RPS` 4x diurnal peak)** and **10x stress (`11.57 RPS` avg, `46.30 RPS` sustained peak)** in [`docs/scalability.md`](docs/scalability.md). Short (`25s–45s`) single-node Locust runs under `LOCAL_FALLBACK` (`25%` sampling) sustained up to `11.73 RPS` and reached **`38.63 RPS`** on a `46.30 RPS` burst target, saturating at single-process `uvicorn` API CPU (`105.3%`) and PostgreSQL (`97.6%–119.4%`). **24-hour sustained capacity and live-LLM 100k/day burst throughput are not claimed from these short local tests.**
- **Production Scaling Path:** Scale stateless FastAPI across multiple Uvicorn workers behind an ALB/Nginx reverse proxy, run dedicated `audit.fast` and `audit.llm` worker autoscaling groups, deploy PgBouncer in transaction-pooling mode (`SET LOCAL` safe), partition `processing_events`/`audit_runs` monthly at 10x volume, and enforce Redis token-bucket provider quotas.

---

## 25. Docker Setup & Prerequisites

### Required Tool Versions
- **Container Runtime:** Docker Engine / Docker Desktop with Docker Compose v2
- **Host Python / Tooling:** Python `>= 3.12` and `uv` (`0.10.x`)
- **Frontend Checks (`src/web`):** Node.js `>= 22.6` (required for `node --experimental-strip-types`) and `npm`

### Compose Configurations
- [`docker-compose.eval.yml`](docker-compose.eval.yml): Single isolated Python container running `voxguard eval` (`Dockerfile` built with `uv sync --frozen --no-dev`), requiring zero `.env` file or DB/Redis startup.
- [`docker-compose.yml`](docker-compose.yml): Full 7-service platform stack (`postgres:16-alpine`, `redis:7-alpine`, `migrate`, `api`, `worker`, `scheduler`, `web`) with pinned base image digests and optional `--profile observability` (`prometheus`, `grafana`).

---

## 26. Installation Instructions

### Host Dependencies
```powershell
uv sync --frozen
# Windows fallback if hardlinking fails with os error 396:
uv sync --frozen --link-mode=copy

npm --prefix src/web ci
```

### Full Containerized Stack
```powershell
Copy-Item .env.example .env
docker compose up --build -d --wait
```
Access points:
- Operator Console: `http://localhost:3000`
- REST API & Docs: `http://localhost:8000` (`/healthz`, `/readyz`, `/metrics`)

---

## 27. Environment Configuration

- `.env.example` provides safe `VOXGUARD_ENV=development` placeholders (`change_me_*` / `local_fallback`). Never commit real `.env` files or API keys.
- **Gemini Model Defaults:** `.env.example`, `docker-compose.yml`, `docker-compose.eval.yml`, `Settings` (`config.py`), and `GeminiProvider` (`provider.py`) consistently default to:
  - Analysis: `VOXGUARD_GEMINI_MODEL=gemini-3.5-flash-lite`
  - Verifier: `VOXGUARD_GEMINI_VERIFIER_MODEL=gemini-3.1-flash-lite`
- **Production Secrets Guard:** Setting `VOXGUARD_ENV=production` fails startup if `API_KEY_PEPPER`, `PASSWORD_PEPPER`, `REFRESH_TOKEN_PEPPER`, or `JWT_SIGNING_KEY` are under `32` chars or retain `change_me_` / `dev-only-` prefixes, or if `VOXGUARD_CORS_ORIGINS` contains `*`.
- **`NEXT_PUBLIC_API_BASE_URL` Build Behavior:** Next.js embeds `NEXT_PUBLIC_API_BASE_URL` (`http://localhost:8000` default) into client bundles during `next build`; if changed in `.env`, rebuild `web` (`docker compose up --build -d web`).

---

## 28. One-Command Sample Evaluation

Execute the credential-free isolated sample evaluation without `.env` or pre-started services:
```powershell
docker compose -f docker-compose.eval.yml run --rm --build eval
```
*(POSIX hosts with `make`: `make eval`, `make eval-adversarial`, or `make eval-stratified`.)*

- **Measured clean `--no-cache` build + evaluation time:** `53.37 s` (`BUILD_EXIT=0`, `RUN_EXIT=0`).
- **Expected output:** Prints `VoxGuard Evaluation Report (eval_datasets/synthetic_v1.jsonl) [LOCAL_FALLBACK]` summarizing `total=25` (`gold_violations=21`), `Precision: 1.0000 (17/17)`, `Recall: 0.8095 (17/21)`, `F1: 0.8947`, `FPR: 0.0000 (0/5)`, `FNR: 0.1905 (4/21)`, `Span Accuracy: exact=1.0 (17/17)`, per-policy metrics, and latency percentiles.

---

## 29. Development Commands

```powershell
# CLI runtime status
uv run --no-sync python -m voxguard.cli status

# Backend lint & strict type checks (54 source files)
uv run --no-sync ruff check src tests migrations
uv run --no-sync mypy src

# Full backend test suite (live provider tests opt-in only)
uv run --no-sync pytest -v

# Opt-in live LLM probe (requires GEMINI_API_KEY / OPENAI_API_KEY)
$env:VOXGUARD_RUN_LIVE_PROVIDER_TESTS="true"
uv run --no-sync pytest tests/integration/test_real_provider_opt_in.py -v
uv run --no-sync python -m voxguard.cli verify-provider --provider gemini

# Host CLI evaluations (synthetic, adversarial, holdout, stratified)
uv run --no-sync voxguard eval --dataset eval_datasets/synthetic_v1.jsonl
uv run --no-sync voxguard eval --dataset eval_datasets/adversarial_v1.jsonl
uv run --no-sync voxguard eval --dataset eval_datasets/holdout_v1.jsonl
uv run --no-sync voxguard eval --dataset eval_datasets/holdout_v1.jsonl --stratified

# Progressive load suite (requires running docker compose stack & uv sync --frozen)
uv run --no-sync python -m tests.load.run_load_suite

# Frontend TypeScript check, unit invariant tests (4/4), and Next.js build (10 routes)
src\web\node_modules\.bin\tsc.cmd --noEmit -p src/web/tsconfig.json
node --experimental-strip-types --test src/web/tests/frontend-invariants.test.ts
npm --prefix src/web run build

# Alembic migration verification
uv run --no-sync alembic current
```

---

## 30. Project Directory Structure

```text
VoxGuard/
├── .dockerignore                 # Container build context exclusions
├── .env.example                  # Development configuration template (placeholders only)
├── .gitignore                    # Secret, venv, build-artifact, and local-state exclusions
├── Dockerfile                    # Pinned Python 3.12 runtime image using uv sync --frozen --no-dev
├── Makefile                      # Convenience shortcuts (`eval`, `load-test`, `run`, `test`, `lint`)
├── README.md                     # Standalone platform documentation
├── alembic.ini                   # Alembic configuration
├── docker-compose.eval.yml       # Isolated single-container CLI evaluation workflow
├── docker-compose.yml            # Full 7-container platform + optional observability profile
├── pyproject.toml                # Pinned Python specs, Ruff, Mypy, Pytest configuration
├── uv.lock                       # Exact Python lockfile
├── docs/                         # Architecture, DB, API contracts, security, testing, scalability, benchmarks, deployment
├── eval_datasets/                # synthetic_v1.jsonl, adversarial_v1.jsonl, holdout_v1.jsonl, adjudication_report.md
├── infra/                        # Prometheus & Grafana configuration
├── migrations/                   # Alembic SQL schema & RLS migrations (0001..0009)
├── src/
│   ├── voxguard/
│   │   ├── cli.py                # Standalone CLI (`status`, `eval`, `verify-provider`)
│   │   ├── main.py               # FastAPI app factory, CORS, health/readiness/metrics
│   │   ├── worker.py             # Celery 5 workers & 15s Beat reconciliation task
│   │   ├── core/                 # Settings, DB RLS/lock helpers, logging scrubber, UUIDv7, errors
│   │   ├── db/                   # SQLAlchemy 2.0 models (20 tables)
│   │   └── modules/              # audit, evaluation, identity, ingestion, pipeline, policies, reviews
│   └── web/                      # Next.js 15 / React 19 / TypeScript console + BFF + invariant tests
└── tests/
    ├── unit/                     # Credential-free unit tests
    ├── integration/              # PostgreSQL 16 end-to-end, RLS, worker, and CORS suites
    ├── invariants/               # Tenant RLS invariant property suite
    └── load/                     # Progressive Locust load & drain verification suite
```

---

## 31. Known Limitations

- **Structured Transcripts Only:** Raw audio capture and speech-to-text (ASR/STT) transcription are out of scope; accepts pre-diarized JSON turns only.
- **Regex/Checksum PII Boundaries:** Masks formatted patterns (cards, Aadhaar, SSN, PAN, phone, email, keyword-adjacent secrets) rather than arbitrary spoken names, street addresses, or spelled-out digits.
- **Fallback Recall Gap:** `LOCAL_FALLBACK` detects deterministic patterns reliably (`P=1.0000`) but misses paraphrased adversarial violations (`R=0.1765–0.2308`) compared to live LLMs (`R=0.6471–0.8571`).
- **Upstream Provider Stability:** Single-vendor Gemini deployments experience occasional upstream `503`/`429`/timeout errors handled fail-honestly via `REVIEW_REQUIRED` (`DETERMINISTIC_ONLY_LLM_DEGRADED`) or `FAILED`.
- **Deferred Admin Endpoints & Custom Metrics:** Agent registration and custom policy-rule CRUD HTTP APIs (`modules/policies`, `/api/v1/agents`) are deferred (ingestion auto-provisions defaults); `/metrics` exposes standard process runtime counters rather than custom domain gauges.
- **Synthetic Benchmark Provenance:** `synthetic_v1`, `adversarial_v1`, and `holdout_v1` are authored synthetic suites rather than blind production contact-center call recordings.

---

## 32. Future Roadmap

- Multi-worker Uvicorn scaling, dedicated split `audit.fast`/`audit.llm` autoscaling pools, and PgBouncer transaction pooling.
- Cross-vendor automatic LLM failover (`gemini <-> openai`) with HITL-calibrated confidence thresholds.
- Spoken-digit normalizer and local on-prem NER pass prior to ingestion storage.
- Full policy version authoring CRUD API + Next.js policy studio + SSRF-hardened signed outbound webhooks.
- Monthly PostgreSQL range partitioning (`audit_runs`, `processing_events`, `transcript_revisions`) and external WORM/KMS audit-chain anchoring.
- Custom Prometheus domain metrics and automated Playwright browser E2E CI suites.

---

## 33. License

No open-source license file is currently included in this repository. All rights reserved until an explicit license is selected.
