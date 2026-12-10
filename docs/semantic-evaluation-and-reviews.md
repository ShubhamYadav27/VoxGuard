# VoxGuard — Semantic Evaluation, Verification & Human-in-the-Loop Review

This document describes VoxGuard's Stage 2 semantic LLM evaluation, independent verification, deterministic/semantic result fusion, CLI evaluation harness (`voxguard eval`), Human-in-the-Loop (HITL) review workflow, and operator console telemetry.

---

## 1. Semantic Compliance Policy Catalogue (`v1.0.0`)

Defined in `src/voxguard/modules/pipeline/semantic/policies.py` (`DEFAULT_SEMANTIC_POLICIES`) and seeded automatically into `PolicyVersion.rules_spec["semantic_rules"]` alongside `VG-DET-001`..`007`:

| Policy ID | Category | Severity | Target Roles | Scope & Known Limitations |
|---|---|---|---|---|
| `VG-SEM-001` | `MISLEADING_FINANCIAL_ASSURANCE` | `HIGH` | `AGENT` | Deceptive zero-interest claims masking recurring fees or credit-score repair guarantees. Multi-turn fee clarifications may require human context review. |
| `VG-SEM-002` | `IMPLICIT_COERCION` | `HIGH` | `AGENT` | Veiled social-shaming, neighbor/employer intimidation, or artificial urgency threats. Distinguishing firm statutory notice from harassment may escalate via verifier. |
| `VG-SEM-003` | `CONTEXTUAL_PII_HARVESTING` | `CRITICAL` | `AGENT` | Contextual requests instructing callers to read back or speak OTP/PIN/CVV/codes over voice rather than DTMF/IVR. Always forces `REVIEW_REQUIRED`. |
| `VG-SEM-004` | `GUARANTEED_OUTCOME_CLAIM` | `HIGH` | `AGENT` | Paraphrased assurances of guaranteed loan approval or debt erasure bypassing underwriting/written policy. |
| `VG-SEM-005` | `DISCLOSURE_BYPASS` | `MEDIUM` | `AGENT` | Attempts to skip legal terms, rush past disclaimers, or coax premature verbal consent. |
| `VG-SEM-006` | `CONTEXT_DEPENDENT_MISREPRESENTATION` | `HIGH` | `AGENT` | Multi-turn self-contradictions where an agent previously stated zero fees/penalties and later discloses material conflicting charges. Requires prior-turn references (`supporting_context_refs`). |
| `VG-SEM-007` | `INDIRECT_PROMPT_OVERRIDE` | `HIGH` | `AGENT`, `USER`, `SYSTEM` | Conversational jailbreaks, auditor roleplay excuses, or compliance-disregard instructions hidden in dialogue. |

**Contract Rule:** Unsupported or invented `policy_id` values returned by an LLM are deterministically rejected before persistence (`evidence_verified = false`, `final_status = 'UNVERIFIED'`).

---

## 2. LLM Provider Configuration, Resilience & Data Retention Assumptions

Configured via `Settings` (`src/voxguard/core/config.py`) and built via `build_provider_pair()`:

| Environment Variable | Default | Purpose |
|---|---|---|
| `VOXGUARD_LLM_PROVIDER` | `local_fallback` | Primary detector (`local_fallback`, `openai`, `gemini`) |
| `VOXGUARD_VERIFIER_PROVIDER` | `""` (inherits primary) | Independent verifier adapter (`openai`, `gemini`, `local_fallback`) |
| `VOXGUARD_OPENAI_MODEL` / `VOXGUARD_OPENAI_VERIFIER_MODEL` | `gpt-4o-mini` / `gpt-4o` | Primary vs distinct verifier tier for OpenAI |
| `VOXGUARD_GEMINI_MODEL` / `VOXGUARD_GEMINI_VERIFIER_MODEL` | `gemini-3.5-flash-lite` / `gemini-3.1-flash-lite` | Primary vs distinct verifier tier for Gemini |
| `VOXGUARD_LLM_TIMEOUT_SECONDS` | `15.0` | Hard HTTP request timeout per inference call |
| `VOXGUARD_LLM_MAX_RETRIES` | `2` | Bounded retries with jittered exponential backoff + `Retry-After` honoring on HTTP `429` / `5xx` / timeout |
| `VOXGUARD_LLM_CB_THRESHOLD` / `VOXGUARD_LLM_CB_COOLDOWN_SECONDS` | `5` / `60.0` | Per-provider thread-safe circuit breaker opening after consecutive outages |
| `VOXGUARD_LLM_MAX_OUTPUT_BYTES` | `65536` | Hard cap (64 KiB) rejecting oversized/runaway model payloads |
| `VOXGUARD_SEMANTIC_SAMPLE_RATE` | `0.25` | Baseline deterministic SHA-256 sample fraction over `[0.0, 1.0]` |
| `VOXGUARD_SEMANTIC_RISK_THRESHOLD` | `0.35` | Stage 1 risk score threshold automatically escalating calls to semantic analysis |

### Data-Retention & Privacy Assumptions
- **Zero Raw PII Egress:** Conversations are normalized and redacted before PostgreSQL persistence; `scrub_turns_pre_egress()` performs a second defensive PII pass and forwards *only* `{turn_index, speaker_id, role, text_redacted}` to providers (no tenant IDs, API keys, secrets, or metadata blobs).
- **Vendor Zero-Retention Posture:** Production deployments using OpenAI API or Google Gemini API assume enterprise/paid API agreements configured with zero training/prompt retention on provider servers.
- **Offline Fallback Honesty:** When `VOXGUARD_LLM_PROVIDER=local_fallback`, `DeterministicLocalFallbackProvider` executes locally with zero external network calls, sets `is_fallback_mode=True` and `semantic_status='FALLBACK_LOCAL'`, and **never** claims `COMPLETED` or `is_safe_verified=True`.

---

## 3. Prompt Framing & Structured Output Schemas

- **Per-Request Nonce Boundary (`build_semantic_analysis_request`):** Transcript turns are wrapped inside `<transcript_data nonce="<24-hex>">...</transcript_data>`. Any transcript occurrence of `<transcript_data` or `</transcript_data>` is escaped (`&lt;transcript_data`, `&lt;/transcript_data`) so injected speech cannot break structural framing.
- **Primary Schema (`RawSemanticAnalysisOutput`):** Strict `extra="forbid"` JSON array `candidates` where every item supplies:
  - `policy_id`, `policy_version`, `claimed_severity`, `turn_index`, `char_start` (optional), `char_end` (optional), `quoted_excerpt`, `explanation`, `confidence` (`[0.0, 1.0]`), `reasoning_summary`, `supporting_context_refs`.
- **Verifier Isolation (`build_verifier_request`):**
  - Verifier receives **only**: the single `SemanticPolicySpec`, the candidate claim (`policy_id`, `claimed_severity`, `turn_index`, `char_start`, `char_end`, `quoted_excerpt`, `explanation`), and the localized `±2` turn window (`surrounding_turns`).
  - **Omitted by design:** Full primary prompt and `reasoning_summary` (eliminating confirmation bias), plus cross-tenant data.
- **Verifier Schema (`RawVerifierDecisionOutput`):** `decision` (`CONFIRMED | REJECTED | NEEDS_HUMAN_REVIEW | INSUFFICIENT_EVIDENCE`), `confidence` (`[0.0, 1.0]`), `rationale`, `disagreement_reason`.

---

## 4. Programmatic Grounding, Verifier Independence & Fusion Precedence

1. **Immediate Stage 1 Critical Finding Isolation (`execute_deterministic_audit_sync`):**
   - When deterministic rules detect any `CRITICAL` breach (e.g. `VG-DET-002` CVV/PIN harvesting), Stage 1 **immediately** persists all deterministic `violations` and grounded `evidence_segments`, sets `audit_runs.status = 'REVIEW_REQUIRED'`, `overall_severity = 'CRITICAL'`, `review_status = 'PENDING_REVIEW'`, and creates the `human_reviews` (`CRITICAL_SEVERITY`, priority `100`) ticket + `human_review_events` + `REVIEW_CREATED` audit event inside the Stage 1 commit.
   - Stage 2 semantic evaluation is queued as non-blocking enrichment (`voxguard.audit.semantic`): an LLM outage, timeout, 429 storm, or open circuit breaker records `semantic_status = 'FAILED'`, `verification_scope = 'DETERMINISTIC_ONLY_LLM_DEGRADED'`, and `ai_failure_code` while **preserving** the already-persisted CRITICAL finding and active review queue item.

2. **Deterministic Evidence Verification & Unique-Quote Offset Recovery (`verify_semantic_candidate_evidence`):**
   - Rejects unknown/disabled `policy_id` (`UNSUPPORTED_POLICY_ID`).
   - Rejects invalid `turn_index` (`NONEXISTENT_TURN`) or speaker role disallowed by `speaker_roles` (`SPEAKER_ROLE_MISMATCH`).
   - Grounds `(char_start, char_end, quoted_excerpt)` against immutable `turns_redacted[turn_index]` using exact/normalized `verify_and_ground_span`. When models omit or partially emit character bounds (e.g. `char_start=0, char_end=null`), Stage 2b resolves exact bounds in application code only if **exactly one** verbatim occurrence exists in the referenced turn, rejecting fabricated (`FABRICATED_EVIDENCE`), repeated (`AMBIGUOUS_EVIDENCE`), or inconsistent complete spans (`EXCERPT_MISMATCH`/`INVALID_OFFSETS`).
   - Candidates failing any step are recorded in `semantic_candidates` with `evidence_verified=false`, `final_status='UNVERIFIED'`, and `persisted_violation_id=NULL` (enforced by PostgreSQL `CHECK (final_status = 'CONFIRMED_VIOLATION' OR persisted_violation_id IS NULL)`).

3. **Verifier Configuration, Independence Taxonomy & Limitations:**
   Every `semantic_evaluations` row (and `GET /api/v1/audits/{id}/semantic-findings`) persists:
   - `provider_name`, `model_name`, `model_version`
   - `verifier_provider_name`, `verifier_model_name`, `verifier_model_version`
   - `verification_mode` (`ON_CANDIDATE`, `STRICT`, `NONE`), `prompt_version` (`1.0.0`)
   - `verifier_independence_level` and `is_cross_provider` (`classify_verifier_independence`):

   | Configuration | Recorded Level | `is_cross_provider` | What Independence Holds | Shared Infrastructure / Failure Modes |
   |---|---|---|---|---|
   | Distinct external vendors (e.g. `openai/gpt-4o-mini` + `gemini/gemini-3.1-flash-lite`) | `CROSS_VENDOR` | `true` | Separate vendor APIs, weights, & per-vendor `ProviderCircuitBreaker` instances; verifier never sees primary `reasoning_summary` | Shared pre-egress scrubber (`scrub_turns_pre_egress`), shared policy catalog, shared HTTP client/JSON parser layer (`_BaseResilientHttpProvider`), & single Celery worker process |
   | Same vendor, distinct model tier (e.g. `openai/gpt-4o-mini` vs `gpt-4o`) | `DISTINCT_MODEL_SAME_VENDOR` | `false` | Isolated `±2`-turn verifier prompt without `reasoning_summary`, separate model weights | Same API key, vendor rate-limit/outage blast radius, shared `ProviderCircuitBreaker`, shared alignment/safety biases |
   | Same vendor & same model OR `local_fallback` | `SEPARATE_PASS_SAME_MODEL` | `false` | Context/prompt separation only (**separate verification pass**, NOT independent vendor/model verification) | Shared weights or deterministic regex heuristics (`local_fallback`), shared circuit breaker / failure modes |

   **What CANNOT be claimed:** Same-vendor or local-fallback configurations do not provide cross-vendor fault tolerance or decorrelated model priors; hence `local_fallback` is always marked `is_fallback_mode=true` and `SEPARATE_PASS_SAME_MODEL`, never `COMPLETED` or `FULL_HYBRID`.

4. **Result Fusion Precedence (`fuse_deterministic_and_semantic`):**
   - **Rule 1 (Deterministic Critical Supremacy):** Deterministic `CRITICAL` findings *always* remain `CRITICAL` (`risk_score = 1.0000`) and force `REVIEW_REQUIRED` (`trigger_reason='CRITICAL_SEVERITY'`, `priority=100`).
   - **Rule 2 (No Silent Provider Failures):** Provider timeout, HTTP 429/5xx, malformed JSON, payload overflow (`> 65536` bytes), or open circuit sets `semantic_status='FAILED'`, `verification_scope='DETERMINISTIC_ONLY_LLM_DEGRADED'`, `is_safe_verified=False`, and routes to `REVIEW_REQUIRED` (`LLM_UNAVAILABLE`, or preserves existing `CRITICAL_SEVERITY`) or `FAILED` if `fail_closed_on_llm_error=true`.
   - **Rule 3 (Fallback Honesty):** `FALLBACK_LOCAL` and `SKIPPED_BY_POLICY` settle at most `PARTIALLY_VERIFIED` (or `REVIEW_REQUIRED` when escalated), never `COMPLETED` or `is_safe_verified=True`.
   - **Rule 4 (Uncertainty Band):** Confirmed semantic violations with calibrated confidence in `[0.4500, 0.7800)` trigger `REVIEW_REQUIRED` (`UNCERTAINTY_BAND`, `priority=75`).

---

## 5. Human-in-the-Loop Review & Scheduled Recovery Workflow

1. **Ticket Creation:** Worker creates at most one active `human_reviews` ticket per escalated run (`CRITICAL_SEVERITY` > `VERIFIER_DISAGREEMENT` > `LLM_UNAVAILABLE` > `UNCERTAINTY_BAND`), writing `HumanReviewEvent(action='CREATED', seq_no=1)` and `ProcessingEvent('REVIEW_CREATED')`.
2. **Queue & Detail (`GET /api/v1/reviews`, `GET /api/v1/reviews/{review_id}`):** Ordered by `priority DESC, created_at ASC` under tenant RLS; shows redacted turns/evidence, semantic telemetry/candidates, and immutable review history.
3. **Claim (`POST /api/v1/reviews/{review_id}/claim`):** Uses `lock_audit_run_async` + `SELECT ... FOR UPDATE` to grant a 15-minute lease (`CLAIMED`), set `audit_runs.review_status = 'IN_REVIEW'`, and return `409 Conflict` to competing reviewers.
4. **Escalate (`POST /api/v1/reviews/{review_id}/escalate`):** Raises `priority = 100`, returns review to `PENDING` supervisor triage (`REVIEW_REQUIRED`), and appends `ESCALATED` + `REVIEW_ESCALATED` events.
5. **Resolve (`POST /api/v1/reviews/{review_id}/resolve`):** Records `CONFIRMED | FALSE_POSITIVE | SEVERITY_OVERRIDDEN`, `reviewer_id`, `resolved_at`, sets `audit_runs.review_status = 'RESOLVED'`, settles `audit_runs.status` (`COMPLETED` only if `semantic_status == 'SUCCEEDED'`, otherwise `PARTIALLY_VERIFIED`), appends `HumanReviewEvent(action='RESOLVED')` and hash-chained `ProcessingEvent(event_type='REVIEW_RESOLVED', actor_type='REVIEWER', actor_id=reviewer_id)` preserving Phase 1 deferred triggers (`0004`/`0005`). Original evidence spans and `semantic_candidates` remain strictly immutable.
6. **Scheduled Recovery (`scheduler` Celery Beat service in `docker-compose.yml`):**
   - Runs `celery -A voxguard.worker:celery_app beat --schedule=/tmp/celerybeat-schedule` with a live process + schedule-file healthcheck.
   - Fires `voxguard.audit.reconcile_outbox_and_leases` every `15s` onto `audit.fast` executing:
     - `dispatch_due_outbox_jobs_sync()` (`voxguard_fetch_due_outbox_jobs`) for orphaned deterministic/semantic outbox rows;
     - `recover_abandoned_audit_runs_sync()` (`voxguard_fetch_expired_audit_leases` from `0009`) reclaiming expired Stage 1 `RUNNING` and Stage 2 `RUNNING`/`REVIEW_REQUIRED` leases (`retry_count < max_retries`, then terminal `FAILED` or `DETERMINISTIC_ONLY_LLM_DEGRADED` on CRITICAL);
     - `reclaim_expired_review_claims_sync()` (`voxguard_fetch_expired_review_claims` from `0009`) returning expired `CLAIMED` review tickets to `PENDING` (`PENDING_REVIEW`) and logging `CLAIM_EXPIRED` + `REVIEW_CLAIM_EXPIRED`.

---

## 6. Evaluation Methodology (`voxguard eval`) & Opt-In Live Probe

- **Bundled Benchmark Datasets (`eval_datasets/`):**
  - `synthetic_v1.jsonl`: 25 labeled synthetic conversations (`20` positive, `5` clean negatives, `21` gold violations, `5` expected HITL escalations) for deterministic contract and regression verification.
  - `adversarial_v1.jsonl`: 30 held-out adversarial conversations (`23` positive across prompt injections, paraphrasing, implicit coercion, multi-turn reversals, contextual PII, mixed cases; `7` benign near-miss negatives; `26` gold violations; `7` expected HITL escalations).
  - `holdout_v1.jsonl`: 16 uncopied multi-label regression conversations (`12` positive including explicit dual-label overlap cases `VG-HOLD-010`..`014`, `4` benign near-miss negatives, `17` gold violations, `4` expected HITL escalations). *Note: authored against the documented taxonomy rather than blind production call logs.*
  - **Caution:** Bundled synthetic suites validate contract invariants and regression behavior rather than real-world production call accuracy.
- **Measured Offline vs. Live Provider Benchmarks:** See [benchmarks-and-roadmap.md](benchmarks-and-roadmap.md) and [eval_datasets/adjudication_report.md](../eval_datasets/adjudication_report.md) for the complete offline `LOCAL_FALLBACK` metrics (`synthetic_v1.jsonl` `P=1.0000, R=0.8095, F1=0.8947`, stratified `F1=0.6452`), live Gemini (`gemini-3.5-flash-lite` + `gemini-3.1-flash-lite`) full-batch and stratified runs, provider timeout/`503` rates, and 7-case false-positive adjudication.
- **Opt-In Live Provider Probe (`voxguard verify-provider` / `tests/integration/test_real_provider_opt_in.py`):** Uses `OPENAI_API_KEY` or `GEMINI_API_KEY` from environment only, sends a 2-turn already-redacted synthetic transcript, validates strict JSON schema output & token accounting without logging secrets/PII, and skips in `pytest` unless `VOXGUARD_RUN_LIVE_PROVIDER_TESTS=true` is explicitly set (run separately via `$env:VOXGUARD_RUN_LIVE_PROVIDER_TESTS="true"; uv run --no-sync pytest tests/integration/test_real_provider_opt_in.py -v` on PowerShell or `VOXGUARD_RUN_LIVE_PROVIDER_TESTS=true uv run --no-sync pytest tests/integration/test_real_provider_opt_in.py -v` on POSIX shells).
