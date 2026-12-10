# VoxGuard — Deployment & Developer Guide

> Practical guide for running VoxGuard locally, validating changes, configuring environment variables, running Alembic database migrations, and preparing production deployments.

---

## 1. Prerequisites & Version Matrix

| Component | Version / Requirement | Usage |
|---|---|---|
| **Docker Engine & Compose v2** | Current stable | Full 7-container platform (`docker compose up --build -d --wait`) and isolated CLI eval (`docker compose -f docker-compose.eval.yml ...`) |
| **Python** | `>= 3.12` | Backend API, Celery workers, CLI, Alembic migrations, Pytest |
| **`uv`** | `0.10.x` | Lockfile-pinned Python dependency resolution (`uv sync --frozen`) |
| **Node.js & `npm`** | Node `>= 22.6` + npm | Next.js 15 operator console, TypeScript checks, native `--experimental-strip-types` invariant tests |
| **PostgreSQL / Redis** | `postgres:16-alpine`, `redis:7-alpine` | Provided via `docker-compose.yml` (pinned image digests) |

---

## 2. Environment Variables Reference

Copy `.env.example` to `.env` for local Compose runs (`never commit .env`):

### Core Runtime & Storage
| Variable | Default / Example | Description |
|---|---|---|
| `VOXGUARD_ENV` | `development` | Set to `production` to enforce strict secret validation and disable dev defaults |
| `VOXGUARD_LOG_LEVEL` | `INFO` | Structured JSON/console log verbosity |
| `DATABASE_URL` | `postgresql+asyncpg://voxguard_app:...@postgres:5432/voxguard` | Async SQLAlchemy URL using non-superuser `voxguard_app` (`FORCE RLS` applies) |
| `DATABASE_SYNC_URL` | `postgresql+psycopg://voxguard_app:...@postgres:5432/voxguard` | Sync Celery worker SQLAlchemy URL (`voxguard_app`) |
| `DATABASE_MIGRATION_URL` | `postgresql+psycopg://voxguard_admin:...@postgres:5432/voxguard` | Elevated owner URL used strictly by `alembic` migrations |
| `REDIS_URL`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND` | `redis://redis:6379/0` / `/1` | Redis broker and result backend URLs |

### Security, JWT & CORS
| Variable | Production Rule | Description |
|---|---|---|
| `API_KEY_PEPPER`, `PASSWORD_PEPPER`, `REFRESH_TOKEN_PEPPER` | `>= 32` chars; cannot start with `change_me_` or `dev-only-` | HMAC/Argon2 cryptographic peppers |
| `JWT_SIGNING_KEY` | `>= 32` chars (`HS256` secret or private PEM for `RS256`/`EdDSA`) | JWT signing material |
| `JWT_PUBLIC_KEY` | Required if `RS256` / `EdDSA` | Public verification key |
| `JWT_ALGORITHM` | `HS256` | Token signature algorithm |
| `VOXGUARD_CORS_ORIGINS` | Explicit origins only (wildcard `*` rejected) | Defaults to `http://localhost:3000,http://127.0.0.1:3000` |
| `NEXT_PUBLIC_API_BASE_URL` | `http://localhost:8000` | Build-time public API base URL inlined into Next.js client bundle (`docker compose build web` if modified) |

### Semantic Pipeline & LLM Providers
| Variable | Default | Description |
|---|---|---|
| `VOXGUARD_LLM_PROVIDER` | `local_fallback` | Primary semantic detector (`local_fallback`, `gemini`, `openai`) |
| `VOXGUARD_VERIFIER_PROVIDER` | `""` (inherits primary) | Optional cross-vendor verifier provider (`gemini`, `openai`, `local_fallback`) |
| `VOXGUARD_GEMINI_MODEL` | `gemini-3.5-flash-lite` | Primary Gemini model |
| `VOXGUARD_GEMINI_VERIFIER_MODEL` | `gemini-3.1-flash-lite` | Isolated verifier Gemini model |
| `VOXGUARD_OPENAI_MODEL` / `VOXGUARD_OPENAI_VERIFIER_MODEL` | `gpt-4o-mini` / `gpt-4o` | Primary and verifier OpenAI models |
| `GEMINI_API_KEY`, `OPENAI_API_KEY` | `""` (optional) | External provider credentials (leave blank for offline `local_fallback`) |
| `VOXGUARD_SEMANTIC_SAMPLE_RATE` | `0.25` | Baseline deterministic SHA-256 semantic audit sampling rate |
| `VOXGUARD_SEMANTIC_RISK_THRESHOLD` | `0.35` | Stage 1 risk score threshold automatically triggering Stage 2 |
| `VOXGUARD_LLM_TIMEOUT_SECONDS` / `VOXGUARD_LLM_MAX_RETRIES` | `15.0` / `2` | Per-call timeout and bounded retry configuration |

---

## 3. Quickstart Workflows

### 3.1 Isolated Single-Container CLI Evaluation (No `.env` Needed)
Runs `voxguard eval` against `eval_datasets/synthetic_v1.jsonl` in `LOCAL_FALLBACK` mode inside a pinned container without starting PostgreSQL, Redis, or Next.js:
```powershell
docker compose -f docker-compose.eval.yml run --rm --build eval
# POSIX Make shortcut:
make eval
```
Additional datasets:
```powershell
docker compose -f docker-compose.eval.yml run --rm --build eval voxguard eval --dataset eval_datasets/adversarial_v1.jsonl
docker compose -f docker-compose.eval.yml run --rm --build eval voxguard eval --dataset eval_datasets/holdout_v1.jsonl
```

### 3.2 Full Platform Stack (7 Containers + Optional Observability)
```powershell
Copy-Item .env.example .env
docker compose up --build -d --wait
```
Optional Prometheus (`:9090`) and Grafana (`:3001`):
```powershell
docker compose --profile observability up --build -d --wait
```
Services exposed locally:
- Next.js Operator Console: `http://localhost:3000`
- FastAPI REST API + OpenAPI Docs: `http://localhost:8000` (`/healthz`, `/readyz`, `/metrics`)
- PostgreSQL 16 (`5432`), Redis 7 (`6379`)

---

## 4. Host Developer Workflow & Migrations

Install pinned host dependencies:
```powershell
uv sync --frozen
# Windows fallback if hardlinking fails with os error 396:
uv sync --frozen --link-mode=copy

npm --prefix src/web ci
```

### Database Migrations (`0001`–`0009`)
Migrations run under owner credentials (`DATABASE_MIGRATION_URL`) and provision least-privilege role `voxguard_app`, `FORCE RLS` policies across all 18 tenant-scoped tables, deferred cross-table constraint triggers, and `SECURITY DEFINER` lease/rotation helpers:
```powershell
uv run --no-sync alembic upgrade head
uv run --no-sync alembic current
```

### Quality Gates (Lint, Type-Check, Tests & Frontend Build)
```powershell
# Backend static checks
uv run --no-sync ruff check src tests migrations
uv run --no-sync mypy src

# Full backend unit + PostgreSQL integration/invariant suite (live external tests skipped by default)
uv run --no-sync pytest -v

# Frontend checks & production bundle
src\web\node_modules\.bin\tsc.cmd --noEmit -p src/web/tsconfig.json
node --experimental-strip-types --test src/web/tests/frontend-invariants.test.ts
npm --prefix src/web run build
```

---

## 5. Production Deployment Hardening Checklist

1. **Enable Strict Startup Guard:** Set `VOXGUARD_ENV=production` so `Settings` fails fast on placeholder secrets, weak peppers (`<32` chars), wildcard CORS origins, or identical owner/app DB passwords.
2. **Database Role Separation:** Ensure application/worker services use `voxguard_app` (`NOSUPERUSER`, `NOBYPASSRLS`) and never connect with `DATABASE_MIGRATION_URL`.
3. **Terminate TLS Upstream:** Serve Next.js (`src/web`) and FastAPI behind a reverse proxy terminating HTTPS and forwarding `X-Forwarded-Proto: https` so BFF refresh cookies automatically enforce the `Secure` attribute.
4. **Match `NEXT_PUBLIC_API_BASE_URL` at Build Time:** Pass the public API URL via Docker `--build-arg NEXT_PUBLIC_API_BASE_URL=...` (or `.env` + `docker compose build web`) because Next.js inlines public variables at `next build` time.
5. **Provision Multi-Process Scaling for Burst Loads:** Run multiple stateless Uvicorn API workers (`--workers N`) behind a load balancer and scale Celery `audit.llm` worker pools independently of CPU-bound `audit.fast` pools.
