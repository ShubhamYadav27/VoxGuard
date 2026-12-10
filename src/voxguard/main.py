"""FastAPI application entrypoint exposing ops probes and Phase 2 identity routes."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import redis.asyncio as aioredis
from fastapi import FastAPI, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text

from voxguard import __version__
from voxguard.core.config import get_settings
from voxguard.core.db import build_async_engine, build_async_session_factory
from voxguard.core.errors import register_exception_handlers
from voxguard.core.logging import configure_logging
from voxguard.modules.audit.router import router as audit_router
from voxguard.modules.identity.router import router as identity_router
from voxguard.modules.ingestion.router import router as ingestion_router
from voxguard.modules.reviews.router import router as reviews_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize and cleanly dispose database and Redis connections."""
    settings = get_settings()
    configure_logging(settings.voxguard_log_level)
    app.state.db_engine = build_async_engine(settings.database_url)
    app.state.async_session_factory = build_async_session_factory(app.state.db_engine)
    app.state.redis = aioredis.from_url(settings.redis_url, decode_responses=True)
    try:
        yield
    finally:
        await app.state.redis.aclose()
        await app.state.db_engine.dispose()


app = FastAPI(
    title="VoxGuard API",
    version=__version__,
    description="AI Voice Agent Safety & Invariant Verification Platform",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().parsed_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-API-Key"],
    expose_headers=["X-Idempotency-Replayed"],
)
register_exception_handlers(app)
app.include_router(identity_router)
app.include_router(ingestion_router)
app.include_router(audit_router)
app.include_router(reviews_router)


@app.get("/healthz", tags=["ops"])
async def healthz() -> dict[str, str]:
    """Liveness probe confirming FastAPI process responsiveness."""
    return {"status": "ok", "version": __version__}


@app.get("/readyz", tags=["ops"])
async def readyz() -> JSONResponse:
    """Readiness probe checking PostgreSQL and Redis connectivity."""
    checks: dict[str, str] = {"postgres": "error", "redis": "error"}
    http_status = status.HTTP_200_OK

    try:
        async with app.state.db_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        checks["postgres"] = "ok"
    except Exception:
        http_status = status.HTTP_503_SERVICE_UNAVAILABLE

    try:
        pong: Any = await app.state.redis.ping()
        if pong:
            checks["redis"] = "ok"
        else:
            http_status = status.HTTP_503_SERVICE_UNAVAILABLE
    except Exception:
        http_status = status.HTTP_503_SERVICE_UNAVAILABLE

    overall = "ready" if http_status == status.HTTP_200_OK else "degraded"
    return JSONResponse(status_code=http_status, content={"status": overall, "checks": checks})


@app.get("/metrics", tags=["ops"])
async def metrics() -> Response:
    """Prometheus metrics exposition endpoint."""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
