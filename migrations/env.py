"""Alembic migration environment configured for VoxGuard."""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool
from sqlalchemy.engine import URL

from voxguard.core.config import get_settings
from voxguard.core.db import adapt_docker_host_for_client, parse_database_url
from voxguard.db import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_migration_url() -> URL:
    attr_url = config.attributes.get("sqlalchemy_url")
    if attr_url:
        return adapt_docker_host_for_client(parse_database_url(attr_url))
    configured = config.get_main_option("sqlalchemy.url")
    if configured:
        return adapt_docker_host_for_client(parse_database_url(configured))
    env_url = os.getenv("DATABASE_MIGRATION_URL")
    if env_url:
        return adapt_docker_host_for_client(parse_database_url(env_url))
    return adapt_docker_host_for_client(parse_database_url(get_settings().database_migration_url))


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (SQL script generation)."""
    url = _resolve_migration_url()
    context.configure(
        url=url.render_as_string(hide_password=False),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode against PostgreSQL."""
    existing_conn = config.attributes.get("connection")
    if existing_conn is not None:
        context.configure(
            connection=existing_conn,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()
        return

    connectable = create_engine(_resolve_migration_url(), poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
