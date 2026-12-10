# VoxGuard — Scalability & Capacity Analysis (100k Baseline & 10x Stress)

> **Important Note on Analytical Estimates vs. Measured Benchmarks:** Sections 1–4 present **analytical capacity estimates** derived from queuing theory (Little's Law), payload size budgets, and system design parameters. Short-duration progressive load tests (`25s–45s`) executed via `tests/load/` (`LOCAL_FALLBACK` @ 25% sampling) empirically measured ingestion up to `11.73 RPS` sustained (`p95=360 ms`) and `38.63 RPS` peak on a single `46.30 RPS` target burst (single-process Uvicorn CPU saturation); **neither 24-hour sustained soak tests nor live-LLM 100k/day burst tests have been run.**

---

## 1. Workload Traffic Profile, Formulas & Assumptions

Assume an average voice call produces:
- **Turns:** 30 turns/call average (~15 agent + 15 user), ~12 KB raw JSON (~15 KB stored with normalized text + metadata), ~2,000 tokens per LLM semantic evaluation.
- **Traffic Regimes (Explicitly Distinguished):**
  1. **Baseline Average (100,000 calls/day):** Uniform 24-hour rate.
  2. **Baseline Sustained Peak (4x diurnal):** Contact-center business hours concentration ($4\times$ baseline average).
  3. **10x Average Stress (1,000,000 calls/day):** Uniform 24-hour rate at $10\times$ daily volume.
  4. **10x Sustained Peak (4x diurnal over 10x daily volume):** $4\times$ 10x average = **46.30 RPS**.
  5. **10x Micro-Burst (10x burst over 10x average):** Batch end-of-day replay / spike = **115.74 RPS**.
- **Risk-Stratified LLM Routing (Approved Assumption #2):**
  - **100%** of accepted calls execute Stage 1 (Normalization, PII Redaction, Deterministic Rules).
  - **25%** ($f_{\text{llm}} = 0.25$) of calls escalate to Stage 2a (Primary LLM Semantic Detection) — e.g., 15% risk-flagged + 10% random baseline audit sample.
  - **20%** ($f_{\text{verify}} = 0.20$) of Stage 2a calls produce candidate violations triggering Stage 2b (Independent Verifier), treated separately below as optional secondary overhead.

### 1.1 Capacity Formulas
- **Average Ingestion Rate:** $\text{RPS}_{\text{avg}} = \frac{N_{\text{daily}}}{86,400}$
- **Peak / Burst Ingestion Rate:** $\text{RPS}_{\text{regime}} = \text{RPS}_{\text{avg}} \times K_{\text{burst}}$
- **Primary LLM Request Rate (RPM):** $\text{RPM}_{\text{primary}} = \text{RPS}_{\text{regime}} \times f_{\text{llm}} \times 60$
- **Total LLM Requests Including Stage 2b Verifier (RPM):** $\text{RPM}_{\text{total}} = \text{RPM}_{\text{primary}} \times (1 + f_{\text{verify}})$

### 1.2 Throughput & LLM RPM Matrix

| Regime | Call Rate (RPS) | Stage 1 Deterministic (tasks/s) | Primary LLM @ 25% Funnel (RPM) | Primary LLM @ 100% Mode (RPM) | Total w/ 20% Verifier @ 25% / 100% (RPM) |
|---|---|---|---|---|---|
| **Baseline Average (100k/day)** | **1.16 RPS** (`100,000 / 86,400`) | 1.16 tasks/s | **17.4 RPM** | **69.4 RPM** | 20.8 / 83.3 RPM |
| **Baseline 4x Peak** | **4.63 RPS** (`1.1574 × 4`) | 4.63 tasks/s | **69.5 RPM** | **277.8 RPM** | 83.3 / 333.3 RPM |
| **10x Average Stress (1M/day)** | **11.57 RPS** (`1,000,000 / 86,400`) | 11.57 tasks/s | **173.6 RPM** | **694.4 RPM** | 208.3 / 833.3 RPM |
| **10x Sustained Peak (4x)** | **46.30 RPS** (`11.574 × 4`) | 46.30 tasks/s | **694.5 RPM** (`46.30 × 0.25 × 60`) | **2,778 RPM** (`46.30 × 1.0 × 60`) | 833.4 / 3,333.6 RPM |
| **10x Micro-Burst (10x)** | **115.74 RPS** (`11.574 × 10`) | 115.74 tasks/s | **1,736 RPM** (`115.74 × 0.25 × 60`) | **6,944 RPM** (`115.74 × 1.0 × 60`) | 2,083 / 8,333 RPM |

---

## 2. Worker Concurrency & Queue Capacity (Little's Law)

Applying Little's Law ($L = \lambda \cdot W$, where $\lambda$ = arrival rate in req/s and $W$ = mean processing latency):

### 2.1 `audit.fast` Pool (CPU-Bound: Normalizer + PII + Deterministic Rules)
- Estimated service time $W_{\text{fast}} \approx 25\text{ ms}$ (DB fetch + regex/state-machine + DB write).
- **Baseline 4x Peak ($\lambda = 4.63\text{/s}$):** $L = 4.63 \times 0.025 \approx 0.12$ concurrent tasks. **1 worker node (4 prefork processes)** handles ~160 tasks/s ($>30\times$ headroom).
- **10x Sustained Peak ($\lambda = 46.30\text{/s}$):** $L = 46.30 \times 0.025 \approx 1.16$ concurrent tasks (10x micro-burst `115.74/s` $\rightarrow 2.89$ concurrent tasks). **2–4 worker nodes (8–16 total prefork processes)** handle 10x peak and micro-bursts comfortably.

### 2.2 `audit.llm` Pool (I/O-Bound: External Gemini/OpenAI HTTP Calls)
- Estimated external LLM round-trip $W_{\text{llm}} \approx 2.0\text{ s}$ (prompt assembly, network RTT, structured JSON generation, DB persistence).
- **Baseline 4x Peak (25% Funnel, $69.5\text{ RPM} = 1.16\text{ req/s}$ primary; $1.39\text{ req/s}$ w/ verifier):** $L = 1.39 \times 2.0 \approx 2.8$ concurrent I/O tasks. A single Celery I/O worker (`--pool=threads` or `gevent`, concurrency `32`) handles up to `16 req/s` ($>10\times$ headroom).
- **10x Sustained Peak (25% Funnel, $694.5\text{ RPM} = 11.57\text{ req/s}$ primary; $13.89\text{ req/s}$ w/ verifier):** $L = 13.89 \times 2.0 \approx 27.8$ concurrent I/O tasks. Requires **2–3 I/O worker replicas** (`concurrency=50` each = 100–150 concurrent slots), *bounded primarily by upstream LLM provider RPM/TPM quotas*.
- **10x Sustained Peak (100% Mode, $2,778\text{ RPM} = 46.30\text{ req/s}$ primary; $55.56\text{ req/s}$ w/ verifier):** $L = 55.56 \times 2.0 \approx 111.1$ concurrent I/O tasks -> requires **4–6 I/O worker replicas** (`concurrency=50` each) and enterprise LLM quotas (~2,778–3,334 RPM, ~5.6–6.7M TPM at 2k tokens/call).
- **10x Micro-Burst (`115.74 RPS`):** 25% Funnel = $1,736\text{ RPM}$ (`28.9 req/s` primary; `34.7 req/s` w/ verifier $\rightarrow L \approx 69.4$); 100% Mode = $6,944\text{ RPM}$ (`115.74 req/s` primary $\rightarrow L \approx 231.5$). Short micro-bursts are absorbed cleanly by Redis queueing + token-bucket pacing rather than over-provisioning permanent LLM worker pools.

### 2.3 Redis Queue Capacity & Backpressure
- **Payload Size in Redis:** Celery tasks carry **only IDs** (`audit_run_id`, `tenant_id`, `attempt`), ~250 bytes per message—**never** full transcripts.
- **Outage Buffer Sizing (1-hour upstream LLM outage at 10x Sustained Peak, 25% funnel = `694.5 RPM`):**
  - Queued messages $= 694.5 \times 60 \approx 41,670$ tasks (or $\approx 50,000$ including verifier retries).
  - Redis memory $\approx 50,000 \times 1\text{ KB (with Celery envelope overhead)} \approx 50\text{ MB}$.
  - Even a 6-hour LLM outage at 10x 100%-LLM scale ($2,778\text{ RPM} \times 360\text{ min} \approx 1.0\text{M}$ queued IDs) uses $\approx 1.0\text{–}1.2\text{ GB}$ RAM in Redis, well within a `4 GB` Redis instance.
- **Queue Isolation:** Separate queues (`audit.fast`, `audit.llm`, `audit.dlq`) guarantee that an LLM provider slowdown or rate-limit storm **never blocks** Stage 1 deterministic compliance alerts.

---

## 3. Storage Growth & Database Sizing

Per audited call (averages):
- `conversations`: 0.5 KB (row + indexes)
- `transcript_revisions`: 15 KB (JSONB turns + indexes; TOAST-compressed ~6–8 KB on disk)
- `audit_runs`: 0.8 KB
- `violations` + `evidence_segments` (~0.3 violations/call avg): 0.6 KB
- `processing_events` (~5 events/call avg): 2.0 KB
- **Total PostgreSQL Footprint per Call:** **~12–15 KB** (post-TOAST compression, including B-tree/GIN indexes).

| Horizon | Baseline (100k/day) | 10x Stress (1M/day) |
|---|---|---|
| **Daily DB Growth** | ~1.4 GB / day | ~14 GB / day |
| **30-Day Hot Storage** | ~42 GB | ~420 GB |
| **90-Day Hot Storage** | ~126 GB | ~1.26 TB |
| **Daily Rows (`processing_events`)** | 500,000 rows/day | 5,000,000 rows/day |

---

## 4. Bottleneck Analysis at 10x Scale & Remediation Architecture

| Subsystem | 10x Bottleneck Risk | Root Cause | Remediation Architecture |
|---|---|---|---|
| **1. PostgreSQL Write IOPS & Index Bloat** | **High** (at ~350–600 writes/s peak across `audit_runs`, `processing_events`, `transcript_revisions`) | Random UUIDv4 index page splits; unpartitioned `processing_events` hitting 150M rows/month; `VACUUM` lag on `audit_runs` status updates. | 1. Use **UUIDv7** (time-ordered) PKs.<br>2. **Monthly range partitioning** on `processing_events`, `audit_runs`, and `transcript_revisions` (detach & archive partitions >90d to S3/Parquet).<br>3. Partial indexes only on active states (`WHERE status IN ('QUEUED','RUNNING')`). |
| **2. DB Connection Saturation** | **High** (150+ Celery threads + FastAPI workers opening DB connections) | Each PostgreSQL backend consumes ~5–10 MB RAM and lock-table contention spikes above ~200 active connections. | 1. Execute all external Stage 2 LLM + verifier HTTP calls **outside** DB row locks (`execute_semantic_audit_sync` reads snapshot, runs network I/O lock-free, then re-acquires `lock_audit_run_sync` solely for atomic fusion commit).<br>2. Deploy **PgBouncer** in **transaction pooling** mode in front of PostgreSQL (`SET LOCAL app.current_tenant_id` is transaction-scoped). |
| **3. LLM Rate Limits (429s) & Tail Latency** | **Critical** (upstream Gemini/OpenAI RPM/TPM caps) | 10x burst exceeds single-key RPM; synchronous retries cause thundering herd. | 1. Distributed **Redis Token Bucket** pacing per provider.<br>2. **Multi-provider failover** (`Gemini <-> OpenAI`).<br>3. Batch/defer low-priority random-sample audits during peak bursts (`audit.llm.low` priority queue). |
| **4. API Ingestion CPU (PII Regex + JSON)** | **Moderate** (`46–115 RPS` synchronous regex scanning over 30 turns) | Python `re` backtracking or single-worker Uvicorn saturation. | 1. Pre-compile linear-time regexes (`re2` / single-pass scanner).<br>2. Scale stateless FastAPI behind Nginx/ALB (`4–8` Uvicorn workers). |
| **5. `human_reviews` Queue Explosion** | **Operational** (10x violations flooding human reviewers) | Static confidence thresholds sending too many low-impact findings to HITL. | Priority-weighted queue (`CRITICAL` first), auto-collapse repeated identical rule hits per agent/day into cluster summaries, and tune calibration thresholds using HITL feedback. |

---

## 5. Minimum Resource Requirements Estimate

### 5.1 Local Development & Evaluation Environment
- **Single Developer Machine / Container Host:** 4 vCPU, 8 GB RAM, 10 GB disk.
- Supports both isolated sample CLI evaluation (`docker compose -f docker-compose.eval.yml run --rm --build eval` in under 1 minute) and the full 7-container Docker Compose stack (`docker compose up --build -d --wait`).

### 5.2 Production Baseline (100,000 calls/day)
- **FastAPI API:** 2 instances × (2 vCPU, 2 GB RAM)
- **Celery `audit.fast` Workers:** 2 instances × (2 vCPU, 2 GB RAM)
- **Celery `audit.llm` Workers:** 2 instances × (2 vCPU, 4 GB RAM, `gevent`/`threads` concurrency=32)
- **PostgreSQL 16:** 1 Primary + 1 Read Replica (4–8 vCPU, 16–32 GB RAM, 250 GB NVMe SSD) + PgBouncer
- **Redis 7:** 1 Primary (+ replica for HA), 2 vCPU, 4 GB RAM, AOF enabled
- **Monitoring + Next.js UI:** 2 vCPU, 4 GB RAM

### 5.3 10x Stress Target (1,000,000 calls/day)
- **FastAPI API:** 4–6 instances × (4 vCPU, 4 GB RAM) behind load balancer
- **Celery `audit.fast` Workers:** 4 instances × (4 vCPU, 4 GB RAM)
- **Celery `audit.llm` Workers:** 4–6 instances × (2 vCPU, 4 GB RAM, concurrency=50)
- **PostgreSQL 16 (Partitioned):** 16 vCPU, 64 GB RAM, provisioned IOPS NVMe (2 TB), Read Replica for analytics/UI queries + PgBouncer
- **Redis 7:** 4 vCPU, 8–16 GB RAM (AOF + Sentinel/Cluster)
- **Cold Archive:** Object Storage (S3/GCS) for detached partitions > 90 days
