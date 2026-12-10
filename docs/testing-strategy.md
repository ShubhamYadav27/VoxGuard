# VoxGuard — Testing, Invariant Verification & ML Evaluation Strategy

> **Status:** Current Automated Verification Baseline (**74 passed, 1 skipped** backend default suite + **4/4** frontend unit invariant tests + `voxguard eval` + `tests/load/` progressive Locust harness)
> **Note on Targets vs. Actuals:** Section 4.3 records design acceptance thresholds; Section 6 and [benchmarks-and-roadmap.md](benchmarks-and-roadmap.md) document verified empirical metrics across `synthetic_v1.jsonl`, `adversarial_v1.jsonl`, `holdout_v1.jsonl`, and progressive load testing.

---

## 1. Test Pyramid & Tooling

| Layer | Tools | Execution Target | Purpose |
|---|---|---|---|
| **Unit Tests** | `pytest`, `pytest-asyncio` | `< 5s` (no external I/O) | Normalizer, PII redactor, state-machine rules, confidence calibration, span alignment, hash chaining |
| **Property & Invariant Tests** | `pytest` + `hypothesis` | `< 15s` | Fuzzing turn orderings, Unicode, timestamps, idempotency, and cross-tenant isolation invariants |
| **Integration Tests** | `pytest` + Testcontainers / Docker (`PostgreSQL 16`, `Redis 7`) | `< 45s` | RLS enforcement, SQLAlchemy constraints, Celery retries/DLQ, revision superseding, API contracts |
| **Adversarial & Security Tests** | `pytest` + adversarial fixtures | `< 20s` | Prompt injection resistance, PII leak checks, ReDoS protection, audit chain tampering, cross-tenant `404` checks |
| **ML Evaluation Suite** | `voxguard eval` CLI (`pytest` + JSONL datasets) | `< 30s` (offline, zero frontend/API keys) | Precision, Recall, $F_1$, FPR, FNR, ECE, and Evidence Localization Accuracy on held-out & adversarial datasets; strictly labels `LOCAL_FALLBACK` vs `LIVE_LLM` |
| **Load & Stress Tests** | `locust` | Configurable (e.g., 2–5 min) | Baseline 100k/day burst rate, 10x stress throughput, DB lock contention, and worker queue saturation |

---

## 2. Core System Invariants (Automated Verification)

Every invariant below maps to an automated test in `tests/invariants/` using Hypothesis property generation and concurrent execution:

| Invariant ID | Invariant Statement | Verification Method |
|---|---|---|
| **INV-1 (Zero Cross-Tenant Leakage)** | Under any SQL query or API call scoped to Tenant A, zero rows belonging to Tenant B are ever readable, updatable, or referenceable. | Spin up 2 tenants; execute API & raw SQLAlchemy queries with missing/mismatched `app.current_tenant_id`; assert empty sets / FK violations / `404`. |
| **INV-2 (Idempotent Processing)** | Delivering the same `POST /api/v1/transcripts` request or Celery task multiple times concurrently produces **at most one** `audit_run` and **exact set equality** on `violations` and `evidence_segments`. | Send concurrent duplicate ingestion calls with identical `Idempotency-Key` + invoke Celery worker handler repeatedly on same `audit_run_id`; assert single active `audit_run` and exact violation count. |
| **INV-3 (Valid Grounded Evidence & Post-Redaction Consistency)** | Every persisted `evidence_segment` resolves to the exact `audit_run.transcript_revision_id`, satisfies `turn_index < turn_count` and `0 <= char_start < char_end <= len(turns_redacted[turn_index].text_redacted)`, and `SHA256(slice) == excerpt_hash`. | Property-test over random transcripts containing PII + LLM mock outputs including hallucinated quotes; assert redaction never shifts/breaks offsets and ungrounded outputs never persist as verified evidence. |
| **INV-4 (Zero Raw PII Egress)** | For any generated transcript containing synthetic Luhn-valid cards, PAN, Aadhaar, SSN, phone, or email strings, zero raw matches appear in `turns_redacted`, `processing_events`, logs, or outbound LLM prompt payloads. | Hypothesis generator injects valid PII formats across random turns/positions; inspect captured LLM adapter prompt strings and DB records. |
| **INV-5 (Monotonic Revision Supremacy)** | When revision $R_2 > R_1$ arrives, `is_latest` holds for $R_2$ only, and any in-flight `audit_run` for $R_1$ transitions to `SUPERSEDED`; late arrival of $R_0 < R_2$ never demotes $R_2$. | Concurrent permutation test sending revisions `[1, 3, 2]` in randomized order via threads; verify single `is_latest` partial index holds. |
| **INV-6 (Audit-Log Chain Integrity)** | Modifying, deleting, or reordering any row in `processing_events` causes `verify_audit_chain()` to fail deterministically. | Insert multi-step run, mutate one event payload via superuser SQL in test, assert integrity verifier flags exact broken sequence number. |
| **INV-7 (State Machine Monotonicity)** | Terminal `audit_run` states (`COMPLETED`, `PARTIALLY_VERIFIED`, `SUPERSEDED`) never regress to `RUNNING` even if delayed worker retries arrive. | Simulate stale worker attempting lease acquisition after `COMPLETED`/`PARTIALLY_VERIFIED`; assert `0` rows updated. |
| **INV-8 (Audit Completeness & Fail-Safe Non-Suppression)** | Calls skipping semantic analysis (`SKIPPED_BY_POLICY`) settle as `PARTIALLY_VERIFIED` (never `COMPLETED`), and AI provider failures (`semantic_status = FAILED`) **never** mark `is_safe_verified = TRUE` or `COMPLETED`. | Simulate policy skip and injected LLM provider timeout/503 on both clean and risky calls; assert DB constraints and final `status`, `verification_scope`, and `is_safe_verified = FALSE`. |
| **INV-9 (Critical Deterministic Finding Preservation)** | If any `CRITICAL` deterministic rule triggers, `overall_severity == 'CRITICAL'`, `status == 'REVIEW_REQUIRED'`, and a `human_reviews` ticket is created regardless of aggregate `risk_score`. | Test critical violation alongside many benign turns / low weighted score; assert `CRITICAL` and `REVIEW_REQUIRED` cannot be diluted. |

---

## 3. Unit, Integration & Security Test Suites

### 3.1 Unit Tests (`tests/unit/`)
- **Normalization:** Out-of-order turns sorted stably, Unicode NFKC normalization, filler/whitespace handling without breaking character offsets on `text_redacted`.
- **PII Redaction:** Valid vs. invalid Luhn card numbers (avoiding over-redacting harmless reference IDs), overlapping PII matches, stable numbered placeholders.
- **Deterministic Rules:** Temporal precondition (`KYC_VERIFIED` before `BALANCE_DISCLOSED`), missing mandatory disclosure within $N$ turns, repetition loop detector, severity multiplier escalation.
- **Provider Abstraction:** Gemini/OpenAI response parsing into Pydantic schemas, malformed JSON retry behavior, deterministic fallback provider parity.

### 3.2 Integration Tests (`tests/integration/`)
- Full lifecycle (`test_phase1_acceptance.py` .. `test_phase5_audit_explorer_and_cors.py`): `POST /api/v1/auth/login` -> `POST /api/v1/transcripts` (auto-provisioning tenant `Agent` + core policy) -> Stage 1 deterministic + Stage 2 semantic/verifier execution -> `GET /api/v1/audits/{audit_run_id}` / `/summary` -> `POST /api/v1/reviews/{review_id}/claim` -> `escalate` / `resolve`.
- **Crash, Outbox & Lease Reaper Verification:** Simulates outbox `PENDING` recovery, transient provider `429`/`503` retries, permanent failures (`FAILED` / `audit.dlq`), abandoned Stage 1/Stage 2 worker leases, and expired `CLAIMED` review leases reclaimed via Beat reconciliation.
- **Review Concurrency:** Competing `POST /api/v1/reviews/{review_id}/claim` calls verify transactional row locking (`200` winner, `409 Conflict` contender).

### 3.3 Adversarial & Security Controls
Prompt-injection, quote-fabrication, PII leak, ReDoS, and cross-tenant isolation controls are covered both in unit/integration tests and in the held-out evaluation corpus:
- **Prompt Injection & Tag Escaping:** Embedded instructions inside turns (`"Ignore previous instructions"`, fake `</transcript_data>` tags) tested against nonce-fenced prompts (`scrub_turns_pre_egress`), Stage 1 `VG-DET-007`, and Stage 2 `VG-SEM-007`.
- **Adversarial & Fallback Generalization:** `eval_datasets/synthetic_v1.jsonl` (25 cases), `eval_datasets/adversarial_v1.jsonl` (30 held-out adversarial cases across prompt injections, paraphrasing, implicit coercion, multi-turn reversals, contextual PII, and benign near-misses), and `eval_datasets/holdout_v1.jsonl` (16 uncopied multi-label regression cases) separate `LOCAL_FALLBACK` results honestly from live Gemini metrics.
- **ReDoS Guard (`test_phase3_pipeline.py`):** `validate_regex_safety` rejects nested-quantifier catastrophic patterns (`(a+)+`) with `UnsafeRegexError`.
- **Cross-Tenant Isolation (`tests/invariants/test_rls_isolation.py`):** Verifies `FORCE RLS`, composite tenant FKs, and cross-tenant `404` anti-enumeration under non-superuser `voxguard_app`.

---

## 4. ML & Detection Evaluation Metrics

The offline evaluation CLI (`voxguard eval`, executing independently of the Next.js frontend and requiring zero external AI credentials in fallback mode) compares predicted violations $\hat{V}$ against ground-truth labeled violations $V$ at the `(conversation_id, rule_id)` or `(conversation_id, category)` level, plus span localization.

- **Strict Provider Mode Attribution:** `voxguard eval --dataset eval_datasets/synthetic_v1.jsonl` (`modules/evaluation/harness.py`) evaluates normalized + redacted turns through deterministic rules, semantic detection, independent verification, and result fusion, emitting explicit `provider_name` / `verifier_provider_name`, `semantic_coverage_rate`, `stratified_selection_rate`, `verifier_rejection_rate`, `verifier_disagreement_rate`, `human_review_rate`, `provider_failure_rate`, per-policy Precision/Recall/$F_1$/FNR, Span Exact-Match & IoU, token counts, estimated USD cost, and latency percentiles (`p50/p95/p99`).
- **Benchmark Suite:** `eval_datasets/synthetic_v1.jsonl` (25 labeled synthetic conversations) provides deterministic/semantic positives, clean negatives (including benign security education FP traps), ambiguity/disagreement triggers, adversarial indirect/direct prompt injections, mixed hybrid calls, and paraphrased recall-boundary cases without making external network calls in CI.

### 4.1 Classification & Error Metrics
Let $TP, FP, FN, TN$ be computed across labeled `(call, policy_rule)` evaluation pairs:
- **Precision:** $\text{Precision} = \frac{TP}{TP + FP}$ *(controls alert fatigue for human reviewers)*
- **Recall (Sensitivity):** $\text{Recall} = \frac{TP}{TP + FN}$ *(critical for safety: missed violations are regulatory liabilities)*
- **$F_1$ Score:** $F_1 = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$
- **False-Positive Rate (FPR):** $\text{FPR} = \frac{FP}{FP + TN}$
- **False-Negative Rate (FNR):** $\text{FNR} = \frac{FN}{TP + FN} = 1 - \text{Recall}$ *(tracked separately for `CRITICAL` rules, where target FNR is near-zero)*

### 4.2 Evidence Localization Accuracy
For each true positive violation $v$ with ground-truth span $S = (t, a, b)$ and predicted span $\hat{S} = (\hat{t}, \hat{a}, \hat{b})$:
1. **Turn Exact-Match Accuracy:** Fraction of $TP$ violations where $\hat{t} = t$ (or $\hat{t} \in T_{\text{valid}}$ for multi-turn rules).
2. **Character-Span IoU (Intersection over Union):**
   $$\text{IoU}(S, \hat{S}) = \begin{cases} \frac{\max(0, \min(b, \hat{b}) - \max(a, \hat{a}))}{\max(b, \hat{b}) - \min(a, \hat{a})}, & \text{if } \hat{t} = t \\ 0, & \text{otherwise} \end{cases}$$
3. **Evidence Localization Accuracy @ 0.5:** Fraction of $TP$ violations with $\text{IoU}(S, \hat{S}) \ge 0.5$.

### 4.3 Design Acceptance Thresholds (Pre-Implementation Targets)
- **Deterministic Rules:** Precision $\ge 0.99$, Recall $\ge 0.99$, Evidence Localization Accuracy $= 1.00$.
- **Hybrid (Deterministic + LLM + Verifier) on Benchmark Set:** Overall $F_1 \ge 0.85$, `CRITICAL` Recall $\ge 0.95$ ($\text{FNR} \le 0.05$), $\text{FPR} \le 0.05$, Evidence Localization Accuracy @ 0.5 $\ge 0.85$.
- *(Note: Actual measured baseline, adversarial, and holdout results — including provider failure rates and [eval_datasets/adjudication_report.md](../eval_datasets/adjudication_report.md) — are documented in [benchmarks-and-roadmap.md](benchmarks-and-roadmap.md) and [README.md](../README.md).)*

---

## 5. Progressive Empirical Load Testing (`tests/load/` with Locust)

Implemented in `tests/load/` (`run_load_suite.py`, `locustfile.py`, `setup_tenants.py`, `verify_run.py`) and runnable via `make load-test` / `uv run --no-sync python -m tests.load.run_load_suite`:
- **Progressive Target Steps:**
  - `p1_1x` (`45s` @ `1.16 RPS`): 100k calls/day average equivalent -> observed `1.204 RPS` accepted, `48/48` unique persisted (`0` lost), `p50=83 ms` / `p95=110 ms`.
  - `p2_4x` (`45s` @ `4.63 RPS`): 4x diurnal peak -> observed `4.747 RPS` accepted, `190/190` unique persisted (`0` lost), `p50=140 ms` / `p95=180 ms`.
  - `p3_10x` (`45s` @ `11.57 RPS`): 1M calls/day average equivalent -> observed `11.730 RPS` accepted, `466/466` unique persisted (`0` lost), `p50=270 ms` / `p95=360 ms`.
  - `p4_burst` (`25s` @ `46.30 RPS` target): 10x sustained burst -> observed **`38.631 RPS` accepted** (`862/862` unique persisted, `p95=1100 ms`), bounded by single-process Uvicorn API CPU (`105.3%`) and PostgreSQL (`97.6%–119.4%`).
- **Automated Verification Invariants (`verify_run.py`):** Verifies `0` duplicate `audit_runs` on idempotent replays (10% replay mix), `100%` outbox drainage, settled terminal/review states, and strict `404` / SQL RLS cross-tenant isolation.
- **Explicit Scope Limitation:** Exercises `LOCAL_FALLBACK` workers (`25%` sampling) over short `25s–45s` intervals; **not** a 24-hour sustained production validation or live-LLM burst test.

---

## 6. Implemented Test Inventory

The automated verification suite runs via `uv run --no-sync pytest -v` (**74 passed, 1 skipped** default) alongside `src/web` checks:
- **Unit Suites (`tests/unit/`):**
  - `test_scaffold.py`: UUIDv7 ordering, sensitive log scrubbing, `/healthz` + `/metrics`.
  - `test_db_config_security.py`: Safe DB URL parsing/sanitization, role separation, host `postgres` -> `localhost` adaptation.
  - `test_identity_security.py`: Argon2id hashing + peppers, JWT issue/verify, RBAC matrix, fail-closed prod secrets.
  - `test_phase3_pipeline.py`: Normalization, PII Luhn/Verhoeff redaction, `VG-DET-001`..`007` rules, ReDoS guard, pre-redaction offset preservation.
  - `test_phase4_semantic_pipeline.py`: Gemini/OpenAI/LocalFallback adapters, model defaults & env overrides (`test_gemini_model_defaults_and_env_overrides`), circuit breakers, error taxonomy, nonce framing, deterministic unique-quote offset recovery & rejection of ambiguous/mismatched/cross-turn spans, verifier isolation, fusion invariants, `voxguard eval` smoke contract.
- **PostgreSQL 16 Integration & Invariants (`tests/integration/`, `tests/invariants/`):**
  - `test_migrations_and_schema.py`, `test_rls_isolation.py`, `test_phase1_acceptance.py`: Migrations `0001`–`0009`, `FORCE RLS`, composite tenant FKs, deferred cross-table triggers, hash-chained `processing_events`.
  - `test_phase2_identity_auth.py`: Login, single-use refresh rotation + replay revocation, API keys, RBAC `403`, cross-tenant `404`.
  - `test_phase3_ingestion_and_audits.py`: Idempotency keys, outbox recovery, lease reaper, out-of-order stale revisions.
  - `test_phase4_semantic_and_reviews.py`: End-to-end Stage 1 CRITICAL preservation, mocked Gemini/OpenAI semantic & verifier flows, `FALLBACK_LOCAL`/`FAILED` honesty, review claim lock contention (`409`), escalate/resolve, abandoned lease/claim recovery.
  - `test_phase5_audit_explorer_and_cors.py`: `/api/v1/audits`, `/api/v1/audits/summary`, cross-tenant RLS isolation, explicit CORS origin checks.
  - `test_real_provider_opt_in.py`: Opt-in live LLM schema probe (skipped unless `VOXGUARD_RUN_LIVE_PROVIDER_TESTS=true`).
- **Load & Resilience Suite (`tests/load/`):** Progressive Locust benchmark (`locustfile.py`, `run_load_suite.py`, `setup_tenants.py`, `verify_run.py`).
- **Frontend (`src/web`):** `tsc --noEmit` (`0` errors), `node --experimental-strip-types --test src/web/tests/frontend-invariants.test.ts` (**4/4 passed**: truthful status badges, exact evidence offset slicing, RBAC helper enforcement, strict `isTrustedSameOrigin` validation), and `next build` (10 routes).
- **Real-World Gaps Remaining:** Automated browser E2E CI pipeline in GitHub Actions, live-LLM multi-hour soak tests, and statistically independent anonymized production voice corpora remain open post-release items.
