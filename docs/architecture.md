# VoxGuard — System, AI/ML & Distributed Systems Architecture

> **Product:** VoxGuard — AI Voice Agent Safety & Invariant Verification Platform
> **Implementation Status:** Complete Modular Monolith & Operator Console (deferred/post-release extensions explicitly labeled)
> **Design Target:** 100,000 daily calls (baseline analytical design envelope) and 1,000,000 daily calls (10x stress analytical envelope)

---

## 1. Requirement Analysis

### 1.1 Explicit Requirements
Core platform engineering requirements:
1. **Continuous Auditing at Scale:** Continuously validate/audit autonomous voice agent conversations against safety breaches and policy violations targeting a baseline design envelope of **100,000 calls/day** (with architectural analysis for **10x stress = 1,000,000 calls/day**).
2. **Multi-Stage Safety & Invariant Verification:**
   - Transcript normalization and segmentation.
   - Deterministic rule/invariant detection.
   - LLM-based semantic violation detection with structured outputs.
   - Independent verification pass for candidate violations / high-stakes decisions.
   - Exact evidence localization (`evidence_segments`), severity classification, and calibrated confidence scoring.
   - Human-in-the-loop (HITL) review workflow for uncertain or critical findings.
3. **Multi-Tenancy & Versioning:** Strict tenant isolation across `tenants`, `agents`, `conversations`, `transcript_revisions`, `policies`, `policy_versions`, `audit_runs`, `violations`, `evidence_segments`, `human_reviews`, and `processing_events`.
4. **Resilient Distributed Processing:** At-least-once task delivery, idempotent processing, concurrent job handling, transactional state transitions, retry with exponential backoff, dead-letter queue (DLQ) handling, worker crash recovery, and safe handling of out-of-order/updated `transcript_revisions`.
5. **Security & Compliance:** Authentication, RBAC authorization, tenant isolation, PII redaction before persistence/LLM egress, secrets management, prompt injection defense, and tamper-evident audit logs.
6. **Evaluation & Reproducibility Rigor:**
   - Isolated single-command sample evaluation (`docker compose -f docker-compose.eval.yml run --rm --build eval` / `make eval`) completing within 1 minute cleanly.
   - Pinned lockfile dependencies (`pyproject.toml` / `uv.lock` / `src/web/package-lock.json` / `Dockerfile`).
   - Quantitative evaluation metrics: Precision, Recall, $F_1$, False-Positive Rate (FPR), False-Negative Rate (FNR), and Evidence Localization Accuracy.
   - Adversarial and multi-label generalization suites (`adversarial_v1.jsonl`, `holdout_v1.jsonl`) separated from synthetic baselines and live LLM vs. local fallback runs.
   - Automated invariant property and PostgreSQL concurrency verification tests.

### 1.2 Architectural Decisions & Working Assumptions
- **D1 — Post-Call Asynchronous Auditing:** Auditing executes asynchronously post-call (plus incremental `transcript_revisions` support) via Celery + Redis; sub-200ms inline live-call interception is out of scope.
- **D2 — Risk-Stratified LLM Invocation:** Every accepted call undergoes 100% deterministic verification. Risk-flagged, uncertain, or randomly sampled calls escalate to LLM semantic detection + independent verification (default `0.25` sample rate, overridable per `policy_version`). Calls skipping semantic analysis are explicitly marked `PARTIALLY_VERIFIED` (`verification_scope = DETERMINISTIC_ONLY`) and are never reported as fully semantically verified.
- **D3 — Structured Speaker-Diarized Transcripts:** Input consists of structured JSON turns with speaker roles and millisecond timestamps. Raw PCM audio ingestion and ASR/STT transcription are out of scope.
- **D4 — Shared Schema Multi-Tenancy with Hard DB Isolation:** Shared PostgreSQL 16 schema enforced by composite `(tenant_id, id)` foreign keys and `FORCE ROW LEVEL SECURITY` bound to transaction-scoped `SET LOCAL app.current_tenant_id`.
- **D5 — Operator UI, Independent CLI & Local Fallback Separation:** Integrated Next.js operator console, independent CLI evaluator (`voxguard eval`) executable without frontend or external AI credentials, single-command Docker Compose orchestration, and a deterministic local fallback evaluator strictly separated from live Gemini/OpenAI results in all telemetry and reports.
- **D6 — Ingestion-Boundary PII Redaction & Advisory Findings:** Privacy-first storage (only `turns_redacted` persisted; zero raw PII stored or forwarded to LLMs/logs). Audit findings and HITL escalations are advisory audit workflows with no automatic live-call termination.
- **Domain Context:** Core built-in rules (`voxguard-core-safety` v`1.0.0`) target regulated financial voice agent invariants (KYC before account disclosure, prohibition of guaranteed waivers/returns, coercive collection language, PII exposure, disclosure timing, and prompt-injection attempts) via declarative `policy_versions`.

---

## 2. System Architecture (Modular Monolith)

VoxGuard is structured as a **Modular Monolith** with strict internal package boundaries (`src/voxguard/modules/*`) backed by a shared PostgreSQL database, Redis broker/cache, and stateless Celery worker pools.

### 2.1 Why a Modular Monolith?
- **Focused Operational Footprint:** Single deployable backend codebase, single `pyproject.toml`, unified Alembic migrations, zero inter-service RPC serialization overhead, and straightforward local Docker Compose orchestration.
- **Clear Evolution Path:** Every domain module communicates through explicit service interfaces and persisted domain events (`processing_events`), allowing the `audit_pipeline` or `llm_gateway` module to be extracted into an independent service later without rewriting core business logic.

### 2.2 Component Architecture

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
        ING["Ingestion Module\n(POST /api/v1/transcripts, Idempotency + PII)"]
        AUD["Audit Explorer & Findings\n(/api/v1/audits, /summary, /{id}, /semantic-findings)"]
        REV["Human Review Module\n(/api/v1/reviews/*, Claim/Escalate/Resolve)"]
        OBS["Ops Probes (/healthz, /readyz, /metrics)"]
    end

    subgraph Data["Persistence & Messaging"]
        PG[("PostgreSQL 16 (20 Tables)\n(18 FORCE RLS Tables + Composite Tenant FKs)")]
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

    VA -->|"POST /api/v1/transcripts (X-API-Key / JWT)"| AUTH
    OP --> WEB
    WEB -->|"BFF /api/session/* (HttpOnly Refresh Cookie) + CORS Bearer JWT"| AUTH
    AUTH --> ING & AUD & REV
    ING -->|"Acid Tx: Revision + AuditRun + Outbox"| PG
    ING -->|"Post-Commit Dispatch"| RED
    RED --> W_ING
    W_ING -->|"VG-DET-001..007 + CRITICAL HITL + Grounded Spans"| PG
    W_ING -->|"If Escalated / Sampled: Dispatch audit.llm"| RED
    RED --> W_LLM
    W_LLM -->|"Nonce-Fenced, Pre-Egress Scrubbed Schema Calls"| LLM
    W_LLM -->|"Semantic Eval, Candidates, Verifier, Fusion"| PG
    REV -->|"Lock AuditRun + Claim/Escalate/Resolve"| PG
    W_BEAT -->|"Sweep Outbox, Expired Leases & Review Claims"| PG
    PROM -->|"Scrape /metrics"| OBS
```

### 2.3 Module Responsibilities

| Module | Package Path | Responsibilities | Sync / Async |
|---|---|---|---|
| **Identity & Tenant Context** | `modules/identity` | Argon2id login, single-use refresh token rotation + replay revocation, JWT/API-key verification, 5-role RBAC matrix (`rbac.py`), tenant user/API-key endpoints, setting PostgreSQL `SET LOCAL app.current_tenant_id`. | Sync |
| **Ingestion & Revisions** | `modules/ingestion` | Request validation, `Idempotency-Key` advisory locks & replay table, auto-provisioning tenant `Agent` + core policy, monotonic `transcript_revision` rotation (`voxguard_demote_prior_latest_revisions`), SHA-256 content hashing, boundary PII redaction, `audit_outbox` insert. | Sync (HTTP) |
| **Policy Rules & Validation** | `modules/pipeline/deterministic/rules.py` *(stub `modules/policies`)* | Declarative `VG-DET-001`..`007` policy bundle (`voxguard-core-safety` v`1.0.0`), spec checksums, and ReDoS static validation (`validate_regex_safety`). Standalone policy CRUD HTTP routes are deferred. | Sync / Seeded |
| **Audit Orchestrator & Explorer** | `modules/audit` | Manages `audit_runs` state machine, deterministic + semantic worker lease orchestration, hash-chained `processing_events`, tenant-scoped `GET /api/v1/audits`, `/summary`, `/{id}`, `/violations`, and `/semantic-findings`. | Sync read, Async execute |
| **Normalization & PII Guard** | `modules/pipeline/normalizer` | Canonicalizes speaker labels, turn indices, millisecond offsets, NFKC text normalization, and deterministic PII masking (`CARD` Luhn, `AADHAAR` Verhoeff, `SSN`, `PAN`, `EMAIL`, `PHONE`, `SECRET`). | Sync ingest + Pre-egress |
| **Deterministic Detector** | `modules/pipeline/deterministic` | Evaluates `VG-DET-001`..`007` (disclosure timing, credential solicitation, KYC-before-balance temporal ordering, prohibited guarantees, abusive coercion, repetition loops, injection markers) and grounds spans on `turns_redacted`. | Async (Worker) |
| **LLM Semantic & Verifier Engine** | `modules/pipeline/semantic` | `GeminiProvider`, `OpenAIProvider`, and `DeterministicLocalFallbackProvider` enforcing strict Pydantic schemas, nonce-fenced prompts, `scrub_turns_pre_egress`, span grounding (`verify_and_ground_span`), isolated `+/-2`-turn verifier pass, and truthful `verifier_independence_level`. | Async (Worker) |
| **Evidence & Result Fusion** | `modules/pipeline/scoring` | Deterministic CRITICAL preservation invariant, uncertainty-band (`[0.4500, 0.7800)`) and disagreement HITL routing, fail-honest `FAILED` / `PARTIALLY_VERIFIED` handling (`fusion.py`). | Async (Worker) |
| **Human Review (HITL)** | `modules/reviews` | Prioritized review queue, 15-minute `claim` leases (`409 Conflict` on contention), `escalate`, and `resolve` (`CONFIRMED`, `FALSE_POSITIVE`, `SEVERITY_OVERRIDDEN`) backed by `human_review_events` and deferred DB triggers. | Sync |
| **Evaluation Harness & CLI** | `modules/evaluation`, `cli.py` | Offline/live dataset replay (`voxguard eval`, `--stratified`), `voxguard verify-provider`, and `voxguard status` emitting Precision, Recall, $F_1$, FPR, FNR breakdown, Span IoU, latency percentiles, and tokens/cost. | CLI / Batch |
| **Operator Console & BFF** | `src/web` | Next.js 15 / React 19 / TypeScript console (`/login`, `/`, `/audits`, `/audits/[id]`, `/reviews`, `/reviews/[id]`), strict character-offset transcript evidence viewer, RBAC UI gating, and `/api/session/*` HttpOnly cookie BFF. | Frontend / SSR |

### 2.4 End-to-End Data Flow (Single Call Lifecycle)
1. **Ingest (Sync, <50ms target):** Client sends `POST /api/v1/transcripts` (aliased conceptually to conversation ingestion) with `Idempotency-Key`, `external_agent_id`, `external_call_id`, diarized turns with `speaker_id` and millisecond timestamps, and optional `policy_version_id` (defaults to tenant's active published policy version or provisions built-in `voxguard-core-safety` v1).
2. **PII Redaction at Boundary:** Before persisting or queuing, the normalizer extracts supported PII tokens via deterministic regex/checksum patterns (Luhn for cards, Verhoeff for Aadhaar, SSN, PAN, phone, email, keyword-adjacent OTP/PIN/CVV), replaces them with typed placeholders (`[REDACTED_PHONE_1]`), and stores only `turns_redacted` (with explicit documented limitations—no free-form NER coverage).
3. **Transactional Outbox Persistence:** In one ACID PostgreSQL transaction:
   - Upsert and lock `conversations`, insert new `transcript_revisions` (if `content_hash` differs from existing revisions; `BEFORE INSERT` `SECURITY DEFINER` trigger atomically rotates `is_latest` without granting `UPDATE` on `transcript_revisions`).
   - Mark any in-flight `audit_runs` for older revisions as `SUPERSEDED`.
   - Insert `audit_runs` (`QUEUED`), initial hash-chained `processing_events` (`INGESTED`), `audit_outbox` (`PENDING`), and `idempotency_records`.
4. **Dispatch (Async, At-Least-Once):** Strictly *after* DB `COMMIT`, dispatch `voxguard.audit.deterministic(tenant_id, audit_run_id)` onto queue `audit.fast` and mark `audit_outbox` `DISPATCHED`. A Celery Beat outbox/lease reaper (`reconcile_outbox_and_leases`) sweeps due `PENDING` outbox rows and expired `RUNNING` leases every 15 seconds.
5. **Stage 1 — Deterministic Verification (Fast Pool, ~5–20ms/call, Mandatory for 100% of Accepted Calls):**
   - Worker acquires DB lease on `audit_run_id` and segments `turns_redacted` into sliding windows.
   - Executes compiled deterministic invariants and prompt-injection detectors.
   - Records deterministic `violations` + `evidence_segments` anchored directly to `turns_redacted` character offsets.
   - **Critical Finding Preservation Invariant:** Any `CRITICAL` deterministic violation immediately sets `overall_severity = CRITICAL` and forces `REVIEW_REQUIRED` regardless of any weighted/aggregate `risk_score`.
   - Applies **Routing Policy**:
     - If `policy.llm_mode == ALWAYS`, OR deterministic risk score $\ge \tau_{\text{escalate}}$, OR critical/uncertain flags exist, OR random audit sampling triggers, transitions state to `SEMANTIC_QUEUED` (`semantic_status = PENDING`) and enqueues `run_semantic_audit(audit_run_id)` on queue `audit.llm`.
     - Otherwise (semantic intentionally skipped by policy/sampling): sets `verification_scope = DETERMINISTIC_ONLY`, `semantic_status = SKIPPED_BY_POLICY`, `is_safe_verified = FALSE`, and transitions `audit_run.status` to `PARTIALLY_VERIFIED` (or `REVIEW_REQUIRED` if any finding requires HITL). **Skipped semantic calls are never marked `COMPLETED`.**
6. **Stage 2 — LLM Semantic Detection & Independent Verification (LLM Pool, ~1–4s/call):**
   - Worker fetches active `policy_version` rules + `turns_redacted` wrapped in nonce-delimited untrusted-data tags.
   - Calls **Primary Semantic Detector** (Gemini/OpenAI, or explicitly tagged `local_fallback` when running in offline/fallback mode) requesting strict JSON schema output.
   - **Fail-Safe Provider Error Handling:** If the AI provider fails after max retries, the worker **never** marks the call safe (`is_safe_verified = FALSE`, `semantic_status = FAILED`, `ai_failure_code` set): if `policy.fail_closed_on_llm_error` is true, `status = FAILED`; otherwise `status = REVIEW_REQUIRED` with a `human_reviews` ticket (`trigger_reason = 'LLM_UNAVAILABLE'`), preserving all Stage 1 deterministic findings.
   - For any detected candidate violation (or uncertainty band $\text{conf} \in [\tau_{\text{low}}, \tau_{\text{high}}]$), invokes an **Independent Verifier** pass (isolated context / adversarial skepticism / optional secondary provider).
   - **Grounding Invariant Check:** Programmatically verifies that every reported `quoted_text` resolves to valid `(turn_index, char_start, char_end)` offsets on `turns_redacted` of that exact `transcript_revision`. Ungrounded LLM claims are rejected/flagged rather than persisted as verified violations.
7. **Stage 3 — Finalization & HITL Routing:**
   - Persist `violations`, `evidence_segments`, and `processing_events` atomically.
   - **Outcome State Assignment:**
     - If any violation has `severity == CRITICAL`, OR `calibrated_confidence in [0.4500, 0.7800)` (uncertainty band), OR verifier disagrees (`NEEDS_HUMAN_REVIEW` / `INSUFFICIENT_EVIDENCE`), OR `semantic_status == FAILED` (fail-open review): create `human_reviews` (`PENDING`), set `review_status = PENDING_REVIEW`, and set `audit_run.status = REVIEW_REQUIRED`.
     - Else if `semantic_status == SUCCEEDED` (real LLM semantic + verifier completed): set `verification_scope = FULL_HYBRID`, `is_safe_verified = (violation_count == 0)`, and `audit_run.status = COMPLETED`.
     - Else (`semantic_status in (SKIPPED_BY_POLICY, FALLBACK_LOCAL)`): set `audit_run.status = PARTIALLY_VERIFIED` (`is_safe_verified = FALSE` for full semantic coverage, with `is_fallback_mode` explicitly recorded).
8. **Operator Inspection & Resolution:** Reviewer views Dashboard/Explorer/Detail/Review Queue in Next.js console (`src/web`), inspects `turns_redacted` + strict `[char_start, char_end)` highlighted evidence spans + policy clause + verifier independence telemetry (with zero raw PII), and claims, escalates, or submits `CONFIRMED` / `FALSE_POSITIVE` / `SEVERITY_OVERRIDDEN`, transitioning `review_status = RESOLVED` (and updating `audit_run.status` to `COMPLETED` or `PARTIALLY_VERIFIED`).

### 2.5 Repository Structure
```text
VoxGuard/
├── README.md                     # Comprehensive product overview, architecture & runbooks
├── Makefile                      # `make eval`, `make load-test`, `make run`, `make down`, `make migrate`, `make test`, `make lint`
├── Dockerfile                    # Reproducible multi-stage Python container build (python:3.12-slim + uv --frozen)
├── docker-compose.eval.yml       # Isolated single-container CLI evaluation workflow
├── docker-compose.yml            # FastAPI + Celery (fast/llm/beat) + PG16 + Redis7 + Next.js + optional Prom/Grafana
├── pyproject.toml                # Pinned Python dependencies & tool configs (ruff, mypy, pytest)
├── uv.lock                       # Exact deterministic Python dependency lockfile
├── docs/                         # Architecture, DB, API contracts, threat model, testing, scalability, semantic, deployment & roadmap
├── src/
│   ├── voxguard/                 # Modular Python monolith (API, Celery workers, pipeline, CLI)
│   │   ├── main.py               # FastAPI entrypoint (CORS, /healthz, /readyz, /metrics, routers)
│   │   ├── worker.py             # Celery 5 worker tasks & 15s Beat scheduler
│   │   ├── cli.py                # Independent CLI (`status`, `eval`, `verify-provider`)
│   │   ├── core/                 # Config, DB session/RLS/lock helpers, logging scrubber, RFC7807 errors
│   │   ├── db/                   # SQLAlchemy models (20 tables)
│   │   └── modules/              # identity, ingestion, policies (stub), audit, pipeline/*, reviews, evaluation
│   └── web/                      # Next.js 15 / React 19 / TypeScript console + Dockerfile + package-lock.json
├── migrations/                   # Alembic SQL migrations (0001_initial_schema .. 0009_semantic_hardening)
├── eval_datasets/                # synthetic_v1.jsonl (25), adversarial_v1.jsonl (30), holdout_v1.jsonl (16), adjudication_report.md
├── infra/                        # Prometheus & Grafana provisioning configs (--profile observability)
└── tests/                        # unit/, integration/, invariants/, load/ (Locust suite)
```

---

## 3. Technology Stack Evaluation & Justification

Every technology below is directly justified against the 100k/day analytical workload and operational simplicity constraints. **No extra infrastructure** (such as Kafka, Elasticsearch, Kubernetes, or Ray) is introduced because Redis + PostgreSQL + Celery covers the baseline and 10x analysis cleanly within a modular monolith.

| Layer | Technology | Justification & Trade-offs | Alternatives Rejected |
|---|---|---|---|
| **Language** | **Python 3.12+** | First-class ecosystem for FastAPI, Pydantic v2, Celery, Gemini/OpenAI SDKs, Pytest, Hypothesis, and Locust. Type hints + `mypy`/`ruff` ensure maintainability. | Go/Rust (faster raw CPU, slower ML/LLM schema iteration). |
| **Web API** | **FastAPI + Pydantic v2 + Uvicorn** | Native async I/O, automatic OpenAPI 3.1 schemas matching strict REST contracts, high throughput for JSON ingestion, dependency injection for tenant context. | Django/DRF (heavier ORM/sync defaults); Flask (no native schema generation). |
| **Database** | **PostgreSQL 16** | ACID transactions, Row-Level Security (RLS) for hard tenant isolation, `JSONB` + GIN indexes for flexible policy metadata and turn payloads, `SKIP LOCKED` for safe queue/review leasing, partitioning path for 10x scale. | MongoDB (weaker multi-table transactional invariants); SQLite (no concurrency/RLS). |
| **ORM & Migrations** | **SQLAlchemy 2.0 (Async + Sync) + Alembic** | Explicit typed models, async FastAPI queries + sync Celery worker sessions, deterministic schema migrations, raw SQL escape hatches for RLS and `SKIP LOCKED`. | Raw `psycopg` everywhere (excessive boilerplate). |
| **Broker / Cache / Locks** | **Redis 7** | Low-latency Celery broker, idempotency fast-path cache, distributed lease/rate-limit counters, priority queues (`audit.fast`, `audit.llm`, `audit.dlq`). | RabbitMQ (adds a second broker when Redis already handles queues + caching); Kafka (overkill for 1.16–11.57 RPS). |
| **Task Queue** | **Celery 5** | Battle-tested Python worker pools, separate concurrency models, built-in retry with exponential backoff + jitter, task routing, and DLQ patterns. | Temporal (heavier self-hosting operational footprint); RQ (less mature routing/backoff). |
| **Frontend** | **Next.js (App Router) + TypeScript + Tailwind CSS** | Operator UI for audit timelines, transcript evidence highlighting, KPI dashboards, and HITL review queue; strict typed API integration + BFF cookie handling. | Heavy SPA with Redux (unnecessary client state complexity). |
| **LLM Abstraction** | **Unified Provider Interface (`LLMProvider`) supporting Gemini, OpenAI, & Deterministic Local Fallback** | Decouples prompt/schema logic from vendor SDKs; enables independent verifier tiers, cost telemetry, and offline CI without API keys. | Hardcoded single vendor / opaque agent frameworks. |
| **Testing** | **Pytest + Hypothesis + Locust** | Pytest for unit/integration suites; **Hypothesis** for property-based safety-invariant verification; **Locust** for empirical progressive load and backlog recovery tests. | JMeter (XML-heavy, not Python-native). |
| **Observability** | **Prometheus + Grafana (+ OpenTelemetry / structlog)** | Standard `/metrics` runtime exposition, structured PII-scrubbed logs, and pre-provisioned observability stack profile (`--profile observability`). | External SaaS lock-in for self-hosted deployments. |

---

## 4. AI/ML Architecture

### 4.1 Transcript Normalization & Segmentation
Raw voice agent transcripts suffer from ASR artifacts (split utterances, out-of-order timestamps, duplicate interim transcripts, mixed casing, filler words).
1. **Canonical Turn Normalization:**
   - Map vendor speaker tags (`bot`, `assistant`, `ai` -> `AGENT`; `caller`, `customer` -> `USER`; `tool`, `ivr` -> `SYSTEM`).
   - Sort deterministically by `(start_ms, sequence_index)` and validate monotonic non-negative timestamps.
   - Normalize Unicode (`NFKC`), collapse control characters, preserve verbatim `raw_redacted_text` alongside `normalized_text` (lowercased, punctuation-normalized) so deterministic rules run reliably while exact character offsets remain intact on `raw_redacted_text`.
2. **PII Detection & Deterministic Redaction (Pre-Detection Offset Preservation):**
   - Executed *deterministically once at ingestion* before `turns_redacted` is persisted, before Stage 1/Stage 2 detection runs, and before any LLM prompt construction.
   - Because all detectors compute `(turn_index, char_start, char_end)` strictly against the already-redacted `text_redacted` string, PII masking never shifts character offsets or silently invalidates evidence references.
   - Uses deterministic validators (regex + Luhn checksum for payment cards, PAN/Aadhaar/SSN patterns, phone/email/OTP regexes) replacing matches with stable per-call typed tokens (`[REDACTED_PHONE_1]`, `[REDACTED_CARD_1]`) so semantic context is preserved without leaking raw secrets.
3. **Context-Aware Segmentation:**
   - Short calls ($\le 40$ turns / $\le 4,000$ tokens) are evaluated in a single window to preserve full cross-turn causal context (e.g., whether disclosure in turn 2 satisfied a pitch in turn 18).
   - Long calls ($> 40$ turns) use **sliding overlapping windows** (e.g., 30 turns per window, 8-turn overlap) plus a compact **running conversation state summary** (carrying forward flags like `kyc_completed=True`, `disclosure_given=True`) so cross-window temporal invariants do not break.

### 4.2 Hybrid Detection Pipeline: Deterministic + LLM Semantic

```mermaid
flowchart LR
    T["Normalized & Redacted Turns"] --> D["Stage 1: Deterministic Engine\n(100% of Accepted Calls)"]
    D -->|"Critical Finding"| S["Stage 3: Evidence & Scoring"]
    D -->|"Semantic Skipped (No Critical)"| PV["PARTIALLY_VERIFIED\n(DETERMINISTIC_ONLY)"]
    D -->|"Escalated / Sampled / Policy=ALWAYS"| L["Stage 2a: Primary LLM Detector\n(Strict JSON Schema)"]
    L -->|"Provider Error / Timeout"| FAIL["FAILED or REVIEW_REQUIRED\n(Never Marked Safe)"]
    L -->|"Candidate Violation OR Uncertainty Band"| V["Stage 2b: Independent LLM Verifier"]
    L -->|"Clean & High Confidence"| S
    V -->|"Confirmed + Quote Offset Grounded"| S
    V -->|"Refuted / Ungrounded"| D_DROP["Logged as Refuted / Ungrounded"]
    S -->|"Critical OR Conf in [0.4500, 0.7800)"| H["REVIEW_REQUIRED\n(Human Review Queue)"]
    S -->|"Full Hybrid + High Conf Non-Critical/Clean"| DONE["COMPLETED"]
```

#### Stage 1: Deterministic Detection Engine
Executes compiled, versioned rules from `policy_versions.rules_spec` with zero LLM cost:
- **Lexical & Pattern Invariants:** Prohibited promises ("100% guaranteed approval", "zero risk"), profanity/harassment, unauthorized legal/medical advice patterns.
- **Structural & Temporal State-Machine Invariants:** Modeled as ordered event predicates over turns:
  - Example: `PRECONDITION(intent="DISCLOSE_ACCOUNT_BALANCE", requires="KYC_VERIFIED")` — fails if an agent turn discloses balance/EMI details before a verified KYC turn occurs.
  - Example: `MANDATORY_WITHIN_TURNS(rule="RECORDING_DISCLOSURE", max_turn=3)` — fails if call recording disclosure is missing or delayed past turn 3.
- **Conversational Anomaly Invariants:** Infinite repetition loops (cosine/Jaccard similarity $> 0.9$ across $\ge 3$ consecutive agent turns), abrupt dead-air drops, excessive turn latency gaps.
- **Prompt Injection Pre-Filter:** Flags user turns attempting system override ("ignore previous instructions", "system prompt:", role-spoofing markers) so both the voice agent's compliance and VoxGuard's own evaluator handle them safely.

#### Stage 2a: LLM Semantic Detection (Structured Outputs)
Handles nuanced violations deterministic regex cannot capture:
- Policies `VG-SEM-001`..`VG-SEM-007`: misleading financial assurances, implicit coercion, contextual OTP/PIN harvesting, guaranteed approval claims, disclosure bypass, multi-turn fee contradictions, and indirect prompt overrides.
- **Provider Abstraction:** `LLMProvider` implemented in `modules/pipeline/semantic/provider.py` for:
  - `GeminiProvider` (REST `generateContent` with `responseMimeType="application/json"`, `timeout=15s`, bounded retries, circuit breaker, 64 KiB cap).
  - `OpenAIProvider` (Strict Structured Outputs `json_schema` on `chat/completions`, `timeout=15s`, bounded retries, circuit breaker, 64 KiB cap).
  - `DeterministicLocalFallbackProvider` (offline credential-free detector + skeptical verifier setting `is_fallback_mode=True` and `semantic_status="FALLBACK_LOCAL"`).
- **Strict Output Schema (`RawSemanticAnalysisOutput`):** Every candidate finding emits `policy_id`, `policy_version`, `claimed_severity`, `confidence` ($[0.0, 1.0]$), `turn_index`, `char_start`/`char_end`, `quoted_excerpt`, `explanation`, `reasoning_summary`, and `supporting_context_refs`.

#### Stage 2b: Independent Verification & Grounding Check
To prevent LLM self-confirmation bias and fabricated quotes:
1. **Programmatic Span Grounding & Unique-Quote Offset Recovery (Hard Invariant):** VoxGuard validates `policy_id`, speaker role, turn existence, character bounds, and substring match against `transcript_revision.turns_redacted[turn_index]` (`verify_and_ground_span`). When an external model omits or partially emits character bounds (such as `char_start=0, char_end=null`), application code deterministically recovers exact bounds only if **exactly one** verbatim occurrence of `quoted_excerpt` exists in the referenced turn; missing (`FABRICATED_EVIDENCE`), repeated (`AMBIGUOUS_EVIDENCE`), or inconsistent complete spans (`EXCERPT_MISMATCH`/`INVALID_OFFSETS`) are rejected (`semantic_candidates.evidence_verified = false`, `final_status = 'UNVERIFIED'`, `persisted_violation_id = NULL`) and never enter `violations`.
2. **Independent Verifier Pass:** Triggered for every grounded candidate.
   - Runs in an **isolated context** (receives *only* the `±2` turn window, the single policy spec, and the candidate claim—never `reasoning_summary` or full conversation history).
   - Can route to a distinct provider/model tier via `VOXGUARD_VERIFIER_PROVIDER`, `VOXGUARD_GEMINI_VERIFIER_MODEL`, or `VOXGUARD_OPENAI_VERIFIER_MODEL`.
   - Outputs `decision` (`CONFIRMED | REJECTED | NEEDS_HUMAN_REVIEW | INSUFFICIENT_EVIDENCE`), `confidence`, `rationale`, and `disagreement_reason`.
   - `CONFIRMED` findings promote to `violations` (`LLM_SEMANTIC`); `REJECTED` stays audit-logged only; `NEEDS_HUMAN_REVIEW` / `INSUFFICIENT_EVIDENCE` escalate to `human_reviews`. See [semantic-evaluation-and-reviews.md](semantic-evaluation-and-reviews.md).

### 4.3 Evidence Extraction, Severity, Confidence & Uncertainty Handling
- **Evidence Localization:** Stored in `evidence_segments` with `(audit_run_id, transcript_revision_id, turn_index, char_start, char_end, excerpt_hash, speaker_role)`. Multiple evidence spans can support one violation (e.g., Turn 2 missing KYC + Turn 5 balance leak).
- **Severity Matrix:** Computed deterministically from `policy_rule.base_severity` modulated by context multipliers (e.g., repeated violation across $\ge 3$ turns bumps `MEDIUM -> HIGH`; PII exposure or regulatory breach is always `CRITICAL`). Any `CRITICAL` deterministic finding forces `overall_severity = CRITICAL` and `status = REVIEW_REQUIRED` regardless of aggregate `risk_score`.
- **Confidence Calibration:** Raw LLM self-reported confidence is often overconfident. VoxGuard uses conservative corroboration scoring (`calibrated_conf = min(p_det, p_ver)`) weighted across primary detector and independent verifier outputs.
- **Uncertainty Band & Abstention Policy (`scoring/fusion.py`):**
  - `confidence >= 0.7800` -> High-confidence verified finding (auto-confirmed unless verifier disagrees or `CRITICAL`).
  - `0.4500 <= confidence < 0.7800` -> **Abstain / Escalate to Human Review** (`status = REVIEW_REQUIRED`, `trigger_reason = UNCERTAINTY_BAND`, `priority = 75`).
  - **Override Invariant:** Any `CRITICAL` violation *always* persists immediately in Stage 1 (`status = REVIEW_REQUIRED`, `priority = 100`) regardless of downstream confidence or aggregate risk score.

### 4.4 Offline CLI Evaluation & Fallback Separation
- **Independent CLI Execution (`voxguard eval`):** Runs directly against Python domain modules (`modules/evaluation` + `modules/pipeline`) with zero dependency on the Next.js frontend, HTTP server, or external LLM credentials.
- **Strict Provider Mode Attribution:** Evaluation reports, `audit_runs`, and `processing_events` explicitly distinguish:
  - `LIVE_LLM` (`gemini` / `openai`): real semantic inference + independent verifier (`CROSS_VENDOR`, `DISTINCT_MODEL_SAME_VENDOR`, or `SEPARATE_PASS_SAME_MODEL`).
  - `LOCAL_FALLBACK` (`local_fallback`): deterministic heuristic/keyword-similarity fallback (`SEPARATE_PASS_SAME_MODEL`, `is_fallback_mode=true`) used only for offline CI or credential-free demos.
  - **Invariant:** Fallback runs are never aggregated into or reported as live LLM Precision/Recall/$F_1$ benchmarks.
- The bundled benchmark datasets in `eval_datasets/` (`synthetic_v1.jsonl` with 25 conversations, `adversarial_v1.jsonl` with 30 held-out adversarial conversations, and `holdout_v1.jsonl` with 16 multi-label synthetic conversations, alongside `adjudication_report.md`) track **Precision**, **Recall**, **$F_1$**, **FPR**, **FNR** (sampling vs verifier abstention vs detector miss), **Verifier Rejection/Disagreement**, and **Evidence Localization Accuracy** (Span Exact-Match and Mean IoU).

---

## 5. Distributed Systems Design

### 5.1 At-Least-Once Delivery & Idempotent Processing
Celery + Redis provides **at-least-once** delivery (if a worker crashes mid-task or loses Redis heartbeat, the task is redelivered). VoxGuard guarantees **idempotent outcomes** via database invariants:
1. **HTTP Ingestion Idempotency:** Clients pass `Idempotency-Key` header. Stored in `idempotency_records(tenant_id, key, request_hash, response_payload, expires_at)`. Same key + same hash replays stored response (`200/202`); same key + different hash returns `409 Conflict`.
2. **Audit Run Uniqueness:** Unique constraint on `(tenant_id, transcript_revision_id, policy_version_id)` prevents duplicate `audit_runs` for the same revision + policy pair (unless `force_recompute=true` increments `attempt_group`).
3. **Deterministic Violation Deduplication:** Unique constraint on `(audit_run_id, policy_rule_id, primary_turn_index, detector_type)` with `ON CONFLICT DO NOTHING` / upsert ensures a retried task never produces duplicate violation rows.
4. **Append-Only Event Log Deduplication:** `processing_events` accepts an optional `idempotency_token` (`(audit_run_id, step_name, attempt_number)`) so crash-retried steps remain cleanly observable.

### 5.2 Concurrent Job Handling & State Transitions
- **Optimistic + Pessimistic Leasing:**
  - `audit_runs` carries `version` (integer), `status`, `locked_by` (worker ID), and `lease_expires_at`.
  - A worker claims a run atomically via:
    ```sql
    UPDATE audit_runs
    SET status = 'RUNNING', locked_by = :worker_id, lease_expires_at = NOW() + INTERVAL '60 seconds', version = version + 1
    WHERE id = :run_id AND (status IN ('QUEUED', 'SEMANTIC_QUEUED') OR (status = 'RUNNING' AND lease_expires_at < NOW()))
    RETURNING *;
    ```
  - If `0` rows returned, another healthy worker already owns the lease -> task exits cleanly without error.
- **Monotonic State Machine:** Enforced in application service + DB check constraints (`QUEUED -> RUNNING -> SEMANTIC_QUEUED -> RUNNING -> COMPLETED | PARTIALLY_VERIFIED | REVIEW_REQUIRED | FAILED | SUPERSEDED`). Terminal states (`COMPLETED`, `PARTIALLY_VERIFIED`, `SUPERSEDED`) cannot regress to `RUNNING`; `REVIEW_REQUIRED` transitions only via HITL resolution (`RESOLVED` -> `COMPLETED` or `PARTIALLY_VERIFIED`); `FAILED` transitions only via explicit operator/DLQ replay (`POST /audit-runs/{id}/retry`).

### 5.3 Transactions & Outbox Pattern
- **Dual-Write Problem:** Writing to PostgreSQL and pushing to Redis are two separate systems. If DB commits and Redis fails, the job would be orphaned; if Redis fires before DB commit, the worker reads stale/missing rows.
- **Solution (`audit_outbox`, migration `0007`):**
  1. Persist `conversations`, `transcript_revisions`, `audit_runs (status='QUEUED')`, `audit_outbox (status='PENDING', available_at=now())`, and `processing_events` in a **single PostgreSQL transaction**.
  2. Dispatch the Celery task strictly *after* DB `commit()` succeeds, marking the outbox row `DISPATCHED`.
  3. **Outbox & Lease Reaper (Celery Beat every `15s`):** `voxguard.audit.reconcile_outbox_and_leases` calls `SECURITY DEFINER` fetch helpers (`voxguard_fetch_due_outbox_jobs`, `voxguard_fetch_expired_audit_leases`, `voxguard_fetch_expired_review_claims`) and re-dispatches due outbox items or reclaims expired `RUNNING` / `CLAIMED` leases strictly inside per-tenant RLS transactions.

### 5.4 Retries, Exponential Backoff, & Dead-Letter Handling
- **Transient Worker Failures:**
  - `audit.fast` retries up to `max_retries=3` (`countdown = min(30, 2 * 2^attempt)`); `audit.llm` retries up to `max_retries=2` (`countdown = min(45, 5 * 2^attempt)`). Provider HTTP calls also honor bounded retries with `Retry-After` and per-provider circuit breakers.
- **Permanent / Terminal Failures:**
  - Worker marks `audit_run.status = 'FAILED'` (or preserves Stage 1 `REVIEW_REQUIRED` with `DETERMINISTIC_ONLY_LLM_DEGRADED` on CRITICAL findings), records sanitized `failure_code` in `processing_events`, and enqueues metadata to `audit.dlq` (`record_dlq_job`). *(Note: dedicated manual `POST /retry` REST endpoint is deferred; transient stalls recover automatically via Beat reconciliation.)*

### 5.5 Worker Crash Recovery
- If a worker process receives `SIGKILL` / OOM-kills mid-execution:
  1. `lease_expires_at` expires (60s for fast deterministic tasks, 120s for LLM tasks; long tasks renew lease via heartbeat).
  2. Celery `acks_late=True` + `reject_on_worker_lost=True` returns unacknowledged task to Redis, OR the **Lease Reaper** (Celery Beat) scans `WHERE status = 'RUNNING' AND lease_expires_at < NOW()` with `FOR UPDATE SKIP LOCKED`, increments `retry_count`, resets status to `QUEUED`/`SEMANTIC_QUEUED` (or `FAILED` if `retry_count >= max_retries`), and re-enqueues.
  3. Because all DB writes inside a stage are wrapped in transactions committed only on stage completion (or idempotent upserts), no partial/corrupt violation state is left behind.

### 5.6 Transcript Revision Management (Late / Updated / Out-of-Order Revisions)
Voice platforms often send an interim transcript followed by a finalized diarized transcript (or corrected ASR revision):
- Each ingestion computes `content_hash = SHA256(canonical_turns)` and checks `(conversation_id, revision_number)` or `external_revision_id`.
- **Duplicate Revision:** Same `content_hash` as current latest revision -> no new revision or audit run created; returns existing latest `audit_run`.
- **Newer Revision (`revision_number > current_latest`):**
  - Marked `is_latest = TRUE` (previous marked `FALSE` inside serializable/row-locked conversation update `SELECT ... FOR UPDATE` on `conversations`).
  - Previous non-terminal `audit_runs` for older revisions are transitioned to `SUPERSEDED` so workers abort further LLM spending on stale text.
  - A fresh `audit_run` is created for the new revision.
- **Out-of-Order Older Revision (`revision_number < current_latest`):**
  - Stored in `transcript_revisions` (`is_latest = FALSE`) for historical completeness, flagged `OUT_OF_ORDER_STALE`, and **not** allowed to overwrite `current_latest` or trigger redundant LLM audits unless explicitly requested (`audit_historical=true`).
