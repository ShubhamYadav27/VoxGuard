# VoxGuard — Benchmarks, Known Limitations & Future Roadmap

> This document consolidates empirical evaluation benchmarks (`LOCAL_FALLBACK` vs. live Gemini), false-positive adjudication, progressive load measurements (`tests/load/`), architectural limitations, and future engineering roadmap.

---

## 1. Evaluation Corpora & Provenance

| Corpus | Cases | Positive / Neg Calls | Gold Violations | Expected HITL | Provenance & Independence Boundaries |
|---|---|---|---|---|---|
| `eval_datasets/synthetic_v1.jsonl` | 25 | 20 / 5 | 21 | 5 | Baseline synthetic regression & smoke suite across `VG-DET-001`..`007` and `VG-SEM-001`..`007`. |
| `eval_datasets/adversarial_v1.jsonl` | 30 | 23 / 7 | 26 | 7 | Held-out adversarial corpus covering direct/indirect prompt injection, paraphrased violations, multi-turn fee reversals, implicit coercion, contextual PII harvesting, and benign near-miss traps. Authored without tuning rules/heuristics. |
| `eval_datasets/holdout_v1.jsonl` | 16 | 12 / 4 | 17 | 4 | Uncopied multi-label synthetic regression suite (`VG-HOLD-010`..`014` explicit dual-label overlap cases). **Provenance limitation:** authored against the documented policy taxonomy rather than blind production call logs; not a statistically independent external holdout. |

---

## 2. Empirical Classification & Span Localization Benchmarks

`LOCAL_FALLBACK` metrics and `LIVE_LLM` metrics are strictly separated and never aggregated:

| Corpus & Mode | Execution | Precision | Recall | F1 | FPR (Neg Calls) | FNR | Verifier Rejection | Provider Failures |
|---|---|---|---|---|---|---|---|---|
| `eval_datasets/synthetic_v1.jsonl` | `LOCAL_FALLBACK` (Full) | 1.0000 (17/17) | 0.8095 (17/21) | 0.8947 | 0.0000 (0/5) | 0.1905 | 0.0000 (0/11) | 0/25 (0.0%) |
| `eval_datasets/synthetic_v1.jsonl` | `LOCAL_FALLBACK` (`--stratified`) | 1.0000 (10/10) | 0.4762 (10/21) | 0.6452 | 0.0000 (0/5) | 0.5238 | 0.0000 | 0/25 (0.0%) |
| `eval_datasets/adversarial_v1.jsonl` | `LOCAL_FALLBACK` (Full) | 1.0000 (6/6) | 0.2308 (6/26) | 0.3750 | 0.0000 (0/7) | 0.7692 | — | 0/30 (0.0%) |
| `eval_datasets/holdout_v1.jsonl` | `LOCAL_FALLBACK` (Full) | 1.0000 (3/3) | 0.1765 (3/17) | 0.3000 | 0.0000 (0/4) | 0.8235 | — | 0/16 (0.0%) |
| `eval_datasets/synthetic_v1.jsonl` | Live Gemini (Full Batch) | 0.7826 (18/23) | 0.8571 (18/21) | 0.8182 | 0.0000 (0/5) | 0.1429 | 0.1176 (2/17) | 1/25 (4.0%, `TIMEOUT`) |
| `eval_datasets/adversarial_v1.jsonl` | Live Gemini (Full Batch) | 0.9167 (22/24) | 0.8462 (22/26) | 0.8800 | 0.0000 (0/7) | 0.1538 | 0.0526 (1/19) | 2/30 (6.7%, HTTP `503`) |
| `eval_datasets/holdout_v1.jsonl` | Live Gemini (Full Batch) | 1.0000 (11/11) | 0.6471 (11/17) | 0.7857 | 0.0000 (0/4) | 0.3529 | 0.1111 | 3/16 (18.8%, `TIMEOUT`/`503`) |
| `eval_datasets/holdout_v1.jsonl` | Live Gemini (`--stratified`) | 1.0000 (6/6) | 0.3529 (6/17) | 0.5217 | 0.0000 (0/4) | 0.6471 | — | 1/16 (6.25%, HTTP `503`) |

- **Live Gemini Pair Evaluated:** `gemini-3.5-flash-lite` (Stage 2a primary) + `gemini-3.1-flash-lite` (Stage 2b isolated verifier), classified truthfully as `DISTINCT_MODEL_SAME_VENDOR`.
- **Span Grounding & Recovery Impact:** Exact span match and mean IoU equal `1.0` on `LOCAL_FALLBACK` true positives (`17/17` on `synthetic_v1.jsonl`). Deterministic unique-quote offset recovery (`engine.py`, `grounding.py`) resolves cases where Gemini emits `char_start=X, char_end=null` with an exact unique verbatim turn match while continuing to reject missing, ambiguous (`>= 2` matches), or inconsistent spans.
- **False-Positive Adjudication ([adjudication_report.md](../eval_datasets/adjudication_report.md)):** All `7` counted FPs across full-batch live Gemini (`5` on `synthetic_v1.jsonl`, `2` on `adversarial_v1.jsonl`; `0/12` on benign/near-miss calls) were adjudicated as **potentially valid additional policy violations omitted from single-label gold annotations** (`VG-SEM-002`/`003`/`004`/`007` co-firing validly on non-compliant deterministic `VG-DET-*` turns). Original gold datasets and preserved baseline tables remain unaltered.

---

## 3. Progressive Load-Test Measurements (`tests/load/`)

Executed via `uv run --no-sync python -m tests.load.run_load_suite` (`make load-test`) against a local Docker Compose stack running **`LOCAL_FALLBACK` workers at `25%` sampling** across two isolated synthetic tenants with 10% idempotent request replays:

| Phase (Duration) | Target RPS | API Accepted RPS (`202`) | API p50 / p95 (ms) | Unique Persisted / Accepted | Settled Audits/s (`worker+DB`) | Peak Docker CPU (`api` / `worker` / `pg`) |
|---|---|---|---|---|---|---|
| `p1_1x` (`45s`) | 1.16 RPS | 1.204 | 83 / 110 | 48 / 48 (0 lost) | 1.127 | 22.2% / 43.8% / 11.1% |
| `p2_4x` (`45s`) | 4.63 RPS | 4.747 | 140 / 180 | 190 / 190 (0 lost) | 4.356 | 45.0% / 49.8% / 32.2% |
| `p3_10x` (`45s`) | 11.57 RPS | 11.730 | 270 / 360 | 466 / 466 (0 lost) | 10.402 | 31.9% / 84.9% / 50.9% |
| `p4_burst` (`25s`) | 46.30 RPS | **38.631** | **790 / 1100** | 862 / 862 (0 lost) | 34.776 | **105.3%** / 140.3% / 97.6% |

- **Invariants Verified:** `0` HTTP `5xx` errors, `0` lost requests, `0` duplicate `audit_runs`, `100%` outbox drainage, and strict `404` / SQL RLS cross-tenant isolation throughout every phase.
- **Identified Bottlenecks:** Burst saturation at `38.63 RPS` (vs. `46.30 RPS` target) resulted from **single-process `uvicorn` API CPU (`105.3%`)** and **PostgreSQL CPU (`97.6%–119.4%`)**.
- **Load Testing Caveats:** Short-duration (`25s–45s`) `LOCAL_FALLBACK` tests demonstrate short-window single-node ingestion/drain stability only; **24-hour sustained soak tests and live external LLM burst capacity at 100k+ calls/day are not claimed** (live Gemini burst traffic hits upstream `429 RESOURCE_EXHAUSTED` / `503` limits on standard keys).

---

## 4. Known Limitations

1. **Pre-Diarized Structured Input Only:** Accepts JSON transcripts with normalized speaker roles and timestamps; raw audio capture and ASR/STT transcription are not included.
2. **Deterministic PII Redaction Scope:** Covers formatted identifiers and checksummed credentials (Luhn cards, Verhoeff Aadhaar, SSN, PAN, email, phone, keyword-adjacent OTP/PIN/CVV); free-form spoken words for numbers, person names, and street addresses remain outside regex/checksum detection.
3. **Local Fallback Generalization Gap:** Offline fallback heuristics preserve precision (`1.0000`) but exhibit low recall on paraphrased/adversarial dialogues (`R=0.2308` on `adversarial_v1.jsonl`, `R=0.1765` on `holdout_v1.jsonl`) compared to live LLM inference (`R=0.6471–0.8571`).
4. **External LLM Availability & Rate Limits:** Single-vendor Gemini deployments experience upstream timeouts and `503`/`429` transient errors under heavy concurrency, forcing `FAILED` or `REVIEW_REQUIRED` (`DETERMINISTIC_ONLY_LLM_DEGRADED`) fail-honest transitions.
5. **Same-Vendor Independence Bounds:** Using two Gemini tiers gives `DISTINCT_MODEL_SAME_VENDOR` context isolation, not full cross-vendor fault tolerance (unless configured across `openai` + `gemini`).
6. **Deferred Admin UI & Custom Business Metrics:** Agent registration and custom policy-rule authoring REST routes (`modules/policies` / `/api/v1/agents`) and Next.js admin management screens are deferred (`POST /api/v1/transcripts` provisions default `Agent` and `voxguard-core-safety` v`1.0.0`). `/metrics` exposes process-level `prometheus_client` metrics rather than domain counters.
7. **Synthetic Evaluation Corpora:** Evaluation accuracy comes from curated synthetic and authored adversarial corpora rather than blinded real-world production contact-center audio transcripts.
8. **PostgreSQL Hash-Chain Threat Boundary:** Hash chaining in `processing_events` prevents app-role (`voxguard_app`) tampering, whereas external WORM/KMS Merkle anchoring against privileged DBA modification is not yet implemented.

---

## 5. Future Roadmap

- **Multi-Worker & Connection-Pooled Production Scaling:** Horizontal Uvicorn worker scaling (`--workers`), dedicated split `audit.fast` / `audit.llm` worker deployments, Redis token-bucket provider pacing, and PgBouncer transaction pooling.
- **Cross-Vendor Failover & Calibration:** Automatic primary-to-secondary failover (`gemini <-> openai`) and Platt/temperature probability calibration tuned on resolved HITL adjudication outcomes.
- **Spoken-Prose & NER PII Masking:** Spoken-digit normalizer plus optional lightweight on-prem NER pass before ingestion storage.
- **Custom Policy Authoring UI & Webhooks:** Tenant-scoped CRUD endpoints and console views for draft/publish/deprecate `policy_versions`, plus SSRF-hardened signed outbound webhook notifications.
- **Partitioning & External Audit Anchoring:** Monthly PostgreSQL range partitioning on high-volume tables (`processing_events`, `audit_runs`, `transcript_revisions`) and periodic S3 Object-Lock/KMS chain-tip anchoring.
- **Custom Application Prometheus Metrics & CI Playwright E2E:** Export per-stage queue lag, fallback ratio, and HITL escalation gauges on `/metrics`, and automate Playwright end-to-end operator UI tests in CI.
