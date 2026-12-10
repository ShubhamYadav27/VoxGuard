"""Shared pytest fixtures for VoxGuard PostgreSQL 16 integration and RLS tests."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.db import (
    load_dotenv_file,
    resolve_database_urls,
    sanitize_database_url,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def get_migration_url() -> URL:
    """Return owner/admin PostgreSQL URL used exclusively for migrations and fixture setup."""
    migration_url, _ = resolve_database_urls(
        env=os.environ,
        dotenv=load_dotenv_file(REPO_ROOT / ".env"),
    )
    return migration_url


def get_app_sync_url() -> URL:
    """Return non-superuser voxguard_app PostgreSQL URL used by the application."""
    _, app_sync_url = resolve_database_urls(
        env=os.environ,
        dotenv=load_dotenv_file(REPO_ROOT / ".env"),
    )
    return app_sync_url


def build_test_alembic_config(admin_url: URL) -> Config:
    """Create an Alembic Config bound via attributes so special chars (%) never break INI."""
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.attributes["sqlalchemy_url"] = admin_url
    return cfg


@pytest.fixture(scope="session")
def admin_engine() -> Iterator[Engine]:
    """Session-scoped owner engine; fails with sanitized diagnostics if unreachable/mismatched."""
    dotenv_map = load_dotenv_file(REPO_ROOT / ".env")
    migration_url, app_sync_url = resolve_database_urls(env=os.environ, dotenv=dotenv_map)
    # If tests run purely from DATABASE_SYNC_URL in env without .env, propagate runtime password
    # to migration 0002 without ever substituting hardcoded credentials.
    if (
        not os.environ.get("VOXGUARD_APP_DB_PASSWORD")
        and not dotenv_map.get("VOXGUARD_APP_DB_PASSWORD")
        and app_sync_url.password
    ):
        os.environ["VOXGUARD_APP_DB_PASSWORD"] = app_sync_url.password

    engine = create_engine(migration_url, pool_pre_ping=True)
    try:
        with engine.connect() as conn:
            version_num = conn.execute(text("SHOW server_version_num")).scalar_one()
            assert int(version_num) >= 160000, f"Expected PostgreSQL 16+, got {version_num}"
    except SQLAlchemyError as exc:
        engine.dispose()
        raise RuntimeError(
            f"Admin PostgreSQL connection failed for {sanitize_database_url(migration_url)} "
            f"({type(exc).__name__}). Verify PostgreSQL 16 is running and credentials in .env "
            "or environment match the initialized database volume."
        ) from None
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="session")
def app_engine(admin_engine: Engine) -> Iterator[Engine]:
    """Session-scoped non-superuser voxguard_app engine (pool_size=1 to test connection reuse)."""
    app_url = get_app_sync_url()
    engine = create_engine(
        app_url,
        pool_pre_ping=True,
        pool_size=1,
        max_overflow=0,
    )
    try:
        with engine.connect() as conn:
            role = conn.execute(text("SELECT current_user")).scalar_one()
            assert role != admin_engine.url.username, (
                "Runtime app engine must never authenticate as the admin role"
            )
    except SQLAlchemyError as exc:
        engine.dispose()
        raise RuntimeError(
            f"Runtime voxguard_app PostgreSQL connection failed for "
            f"{sanitize_database_url(app_url)} ({type(exc).__name__})."
        ) from None
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="session")
def app_session_factory(app_engine: Engine) -> sessionmaker[Session]:
    """Session factory bound to the non-superuser voxguard_app engine."""
    return sessionmaker(bind=app_engine, expire_on_commit=False)
