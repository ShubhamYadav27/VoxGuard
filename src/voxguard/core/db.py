"""Database engines, safe URL handling, session factories, and RLS helpers."""

import re
import socket
import uuid
from collections.abc import AsyncIterator, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from urllib.parse import parse_qsl, unquote

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.config import get_settings

_SAFE_AUTHORITY_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\])(?::\d+)?$")
_RAW_CRED_URL_RE = re.compile(r"([a-zA-Z0-9_+.-]+://[^:/@\s]+:)([^@\s]+)(@)")


def sanitize_database_url(url_or_str: str | URL) -> str:
    """Render a PostgreSQL URL with password masked, never exposing credentials."""
    if isinstance(url_or_str, URL):
        return url_or_str.render_as_string(hide_password=True)
    try:
        return parse_database_url(url_or_str).render_as_string(hide_password=True)
    except ValueError:
        return _RAW_CRED_URL_RE.sub(r"\1***\3", url_or_str)


def build_database_url(
    *,
    drivername: str,
    username: str,
    password: str,
    host: str,
    port: int,
    database: str,
) -> URL:
    """Construct a SQLAlchemy URL safely without string concatenation."""
    return URL.create(
        drivername=drivername,
        username=username,
        password=password,
        host=host,
        port=port,
        database=database,
    )


def parse_database_url(raw_url: str | URL) -> URL:
    """Parse a database URL safely, supporting passwords with URL-special characters."""
    if isinstance(raw_url, URL):
        return raw_url
    cleaned = raw_url.strip()
    if not cleaned or "://" not in cleaned:
        raise ValueError("Database URL must be non-empty and include a scheme")

    try:
        parsed = make_url(cleaned)
        if parsed.host and _SAFE_AUTHORITY_HOST_RE.fullmatch(parsed.host) and parsed.database:
            return parsed
    except Exception:
        pass

    # Fallback parser for unencoded special characters (e.g. @:/?#%) in password:
    # split authority on the LAST '@' and userinfo on the FIRST ':'.
    scheme, rest = cleaned.split("://", 1)
    if "@" not in rest:
        raise ValueError("Database URL could not be parsed safely")

    userinfo, target = rest.rsplit("@", 1)
    if ":" in userinfo:
        raw_user, raw_password = userinfo.split(":", 1)
        username = unquote(raw_user)
        password = raw_password
    else:
        username = unquote(userinfo)
        password = None

    if "?" in target:
        path_part, query_str = target.split("?", 1)
        query = dict(parse_qsl(query_str))
    else:
        path_part = target
        query = {}

    if "/" not in path_part:
        raise ValueError("Database URL missing database name")
    host_port, database = path_part.split("/", 1)
    if not database:
        raise ValueError("Database URL missing database name")

    if ":" in host_port:
        host, port_str = host_port.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError as exc:
            raise ValueError("Database URL contains an invalid port") from exc
    else:
        host = host_port
        port = 5432

    if not host or not _SAFE_AUTHORITY_HOST_RE.fullmatch(host):
        raise ValueError("Database URL contains an invalid host")

    return URL.create(
        drivername=scheme,
        username=username,
        password=password,
        host=host,
        port=port,
        database=database,
        query=query,
    )


def adapt_docker_host_for_client(url: URL) -> URL:
    """Map Docker-internal 'postgres' host to 'localhost' when running on host OS."""
    if url.host != "postgres" or Path("/.dockerenv").exists():
        return url
    try:
        socket.getaddrinfo("postgres", url.port or 5432)
        return url
    except OSError:
        return url.set(host="localhost")


def load_dotenv_file(path: Path) -> dict[str, str]:
    """Parse key=value pairs from a .env file without mutating process environment."""
    if not path.is_file():
        return {}
    parsed: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        parsed[key] = value
    return parsed


def _cfg_get(key: str, env: Mapping[str, str], dotenv: Mapping[str, str]) -> str | None:
    val = env.get(key)
    if val is not None and val != "":
        return val
    d_val = dotenv.get(key)
    if d_val is not None and d_val != "":
        return d_val
    return None


def resolve_database_urls(
    *,
    env: Mapping[str, str],
    dotenv: Mapping[str, str],
) -> tuple[URL, URL]:
    """Resolve and validate admin/migration and non-superuser app URLs without hardcoded secrets."""
    pg_user = _cfg_get("POSTGRES_USER", env, dotenv)
    pg_password = _cfg_get("POSTGRES_PASSWORD", env, dotenv)
    pg_db = _cfg_get("POSTGRES_DB", env, dotenv) or "voxguard"
    pg_host = _cfg_get("POSTGRES_HOST", env, dotenv) or "localhost"
    pg_port = int(_cfg_get("POSTGRES_PORT", env, dotenv) or "5432")

    app_user = _cfg_get("VOXGUARD_APP_DB_USER", env, dotenv)
    app_password = _cfg_get("VOXGUARD_APP_DB_PASSWORD", env, dotenv)

    raw_mig_url = _cfg_get("DATABASE_MIGRATION_URL", env, dotenv)
    if raw_mig_url is not None:
        migration_url = parse_database_url(raw_mig_url)
    elif pg_password is not None:
        migration_url = build_database_url(
            drivername="postgresql+psycopg",
            username=pg_user or "voxguard_admin",
            password=pg_password,
            host=pg_host,
            port=pg_port,
            database=pg_db,
        )
    else:
        raise RuntimeError(
            "Missing PostgreSQL admin/migration credentials for integration tests: "
            "configure DATABASE_MIGRATION_URL or POSTGRES_PASSWORD in environment or .env."
        )

    raw_sync_url = _cfg_get("DATABASE_SYNC_URL", env, dotenv)
    raw_async_url = _cfg_get("DATABASE_URL", env, dotenv)
    app_async_url = parse_database_url(raw_async_url) if raw_async_url is not None else None

    if raw_sync_url is not None:
        app_sync_url = parse_database_url(raw_sync_url)
    elif app_async_url is not None:
        app_sync_url = app_async_url.set(drivername="postgresql+psycopg")
    elif app_password is not None:
        app_sync_url = build_database_url(
            drivername="postgresql+psycopg",
            username=app_user or "voxguard_app",
            password=app_password,
            host=pg_host,
            port=pg_port,
            database=pg_db,
        )
    else:
        raise RuntimeError(
            "Missing PostgreSQL runtime credentials for integration tests: "
            "configure DATABASE_SYNC_URL, DATABASE_URL, or VOXGUARD_APP_DB_PASSWORD."
        )

    try:
        validate_db_credential_consistency(
            migration_url=migration_url,
            app_sync_url=app_sync_url,
            app_async_url=app_async_url,
            postgres_user=pg_user,
            postgres_password=pg_password,
            app_db_user=app_user,
            app_db_password=app_password,
        )
    except ValueError as exc:
        raise RuntimeError(f"Database configuration mismatch: {exc}") from None

    return (
        adapt_docker_host_for_client(migration_url),
        adapt_docker_host_for_client(app_sync_url),
    )


def validate_db_credential_consistency(
    *,
    migration_url: URL,
    app_sync_url: URL,
    app_async_url: URL | None = None,
    postgres_user: str | None = None,
    postgres_password: str | None = None,
    app_db_user: str | None = None,
    app_db_password: str | None = None,
) -> None:
    """Validate admin/runtime role separation and password consistency without secret leaks."""
    mig_safe = sanitize_database_url(migration_url)
    sync_safe = sanitize_database_url(app_sync_url)

    expected_admin_user = postgres_user or migration_url.username
    expected_app_user = app_db_user or app_sync_url.username

    if not migration_url.username or not migration_url.password:
        raise ValueError(
            f"Migration database URL is missing username or password ({mig_safe})."
        )
    if not app_sync_url.username or not app_sync_url.password:
        raise ValueError(
            f"Runtime sync database URL is missing username or password ({sync_safe})."
        )

    if expected_admin_user and app_sync_url.username == expected_admin_user:
        raise ValueError(
            f"Runtime URL ({sync_safe}) must use non-privileged app role, "
            f"not admin role '{expected_admin_user}'."
        )
    if expected_app_user and migration_url.username == expected_app_user:
        raise ValueError(
            f"Migration URL ({mig_safe}) must use the admin/owner role, "
            f"not runtime role '{expected_app_user}'."
        )

    if postgres_user and migration_url.username != postgres_user:
        raise ValueError(
            f"POSTGRES_USER ('{postgres_user}') does not match username in "
            f"DATABASE_MIGRATION_URL ({mig_safe})."
        )
    if postgres_password is not None and migration_url.password != postgres_password:
        raise ValueError(
            f"POSTGRES_PASSWORD does not match password in DATABASE_MIGRATION_URL ({mig_safe})."
        )

    if app_db_user and app_sync_url.username != app_db_user:
        raise ValueError(
            f"VOXGUARD_APP_DB_USER ('{app_db_user}') does not match username in "
            f"DATABASE_SYNC_URL ({sync_safe})."
        )
    if app_db_password is not None and app_sync_url.password != app_db_password:
        raise ValueError(
            f"VOXGUARD_APP_DB_PASSWORD does not match password in DATABASE_SYNC_URL ({sync_safe})."
        )

    if app_async_url is not None:
        async_safe = sanitize_database_url(app_async_url)
        if expected_admin_user and app_async_url.username == expected_admin_user:
            raise ValueError(
                f"Async runtime URL ({async_safe}) must not use admin role "
                f"'{expected_admin_user}'."
            )
        if app_db_user and app_async_url.username != app_db_user:
            raise ValueError(
                f"VOXGUARD_APP_DB_USER ('{app_db_user}') does not match username in "
                f"DATABASE_URL ({async_safe})."
            )
        if app_db_password is not None and app_async_url.password != app_db_password:
            raise ValueError(
                f"VOXGUARD_APP_DB_PASSWORD does not match password in DATABASE_URL ({async_safe})."
            )


def _validate_tenant_uuid(tenant_id: uuid.UUID) -> str:
    if not isinstance(tenant_id, uuid.UUID):
        raise ValueError("tenant_id must be a valid uuid.UUID instance")
    return str(tenant_id)


def build_async_engine(url: str | URL | None = None) -> AsyncEngine:
    """Create an async SQLAlchemy 2.x engine with safe pool rollback on checkin."""
    settings = get_settings()
    resolved = adapt_docker_host_for_client(parse_database_url(url or settings.database_url))
    return create_async_engine(
        resolved,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
        pool_reset_on_return="rollback",
    )


def build_sync_engine(url: str | URL | None = None) -> Engine:
    """Create a sync SQLAlchemy 2.x engine with safe pool rollback on checkin."""
    settings = get_settings()
    resolved = adapt_docker_host_for_client(parse_database_url(url or settings.database_sync_url))
    return create_engine(
        resolved,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
        pool_reset_on_return="rollback",
    )


def build_async_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create an async session factory bound to an AsyncEngine."""
    return async_sessionmaker(bind=engine, expire_on_commit=False)


def build_sync_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a sync session factory bound to an Engine."""
    return sessionmaker(bind=engine, expire_on_commit=False)


def set_tenant_context_sync(session: Session, tenant_id: uuid.UUID) -> None:
    """Bind app.current_tenant_id strictly to the current transaction (SET LOCAL semantics)."""
    tenant_str = _validate_tenant_uuid(tenant_id)
    session.execute(
        text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"),
        {"tenant_id": tenant_str},
    )


async def set_tenant_context_async(session: AsyncSession, tenant_id: uuid.UUID) -> None:
    """Bind app.current_tenant_id strictly to the current async transaction."""
    tenant_str = _validate_tenant_uuid(tenant_id)
    await session.execute(
        text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"),
        {"tenant_id": tenant_str},
    )


def lock_audit_run_sync(session: Session, audit_run_id: uuid.UUID) -> uuid.UUID | None:
    """Acquire parent-row FOR UPDATE lock on audit_runs to serialize deferred triggers.

    Under PostgreSQL READ COMMITTED, Phase 1 deferred constraint triggers evaluate at COMMIT
    against committed state. Acquiring FOR UPDATE on the parent audit_runs row before
    mutating violations, human_reviews, processing_events, or audit_runs serializes writers
    per audit_run_id in canonical parent-first lock order and prevents MVCC write skew.
    """
    return session.execute(
        text("SELECT id FROM audit_runs WHERE id = :audit_run_id FOR UPDATE"),
        {"audit_run_id": audit_run_id},
    ).scalar_one_or_none()


async def lock_audit_run_async(session: AsyncSession, audit_run_id: uuid.UUID) -> uuid.UUID | None:
    """Async counterpart to lock_audit_run_sync serializing deferred review triggers."""
    res = await session.execute(
        text("SELECT id FROM audit_runs WHERE id = :audit_run_id FOR UPDATE"),
        {"audit_run_id": audit_run_id},
    )
    return res.scalar_one_or_none()


@contextmanager
def tenant_sync_session(
    factory: sessionmaker[Session],
    tenant_id: uuid.UUID,
) -> Iterator[Session]:
    """Open a sync transaction scoped to tenant_id via PostgreSQL RLS."""
    with factory() as session, session.begin():
        set_tenant_context_sync(session, tenant_id)
        yield session


@asynccontextmanager
async def tenant_async_session(
    factory: async_sessionmaker[AsyncSession],
    tenant_id: uuid.UUID,
) -> AsyncIterator[AsyncSession]:
    """Open an async transaction scoped to tenant_id via PostgreSQL RLS."""
    async with factory() as session, session.begin():
        await set_tenant_context_async(session, tenant_id)
        yield session
