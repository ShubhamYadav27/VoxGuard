"""Unit tests for safe PostgreSQL URL parsing, role separation, and mismatch detection."""

from __future__ import annotations

from urllib.parse import quote

import pytest
from alembic.config import Config

from voxguard.core.db import (
    adapt_docker_host_for_client,
    build_database_url,
    parse_database_url,
    resolve_database_urls,
    sanitize_database_url,
)


def test_special_characters_in_password_parsed_and_safe_for_alembic_config() -> None:
    """Passwords with @:/?#%+=& must survive URL construction, parsing, and Alembic Config."""
    special_pw = "p@ss:w/rd?#%+&!=123"
    built = build_database_url(
        drivername="postgresql+psycopg",
        username="voxguard_admin",
        password=special_pw,
        host="localhost",
        port=5432,
        database="voxguard",
    )
    assert built.password == special_pw

    # Encoded string parses back identically
    parsed_encoded = parse_database_url(built.render_as_string(hide_password=False))
    assert parsed_encoded.password == special_pw
    assert parsed_encoded.host == "localhost"
    assert parsed_encoded.database == "voxguard"

    # Unencoded special characters in URL string also parse safely without breaking host
    raw_unencoded = f"postgresql+psycopg://voxguard_admin:{special_pw}@postgres:5432/voxguard"
    parsed_raw = parse_database_url(raw_unencoded)
    assert parsed_raw.password == special_pw
    assert parsed_raw.host == "postgres"
    assert parsed_raw.port == 5432
    assert parsed_raw.database == "voxguard"

    # Alembic Config via attributes avoids ConfigParser '%' interpolation errors
    cfg = Config()
    cfg.attributes["sqlalchemy_url"] = parsed_encoded
    assert cfg.attributes["sqlalchemy_url"].password == special_pw

    # Sanitizer never prints password
    sanitized = sanitize_database_url(raw_unencoded)
    assert special_pw not in sanitized
    assert "***" in sanitized


def test_adapt_docker_host_maps_postgres_to_localhost_on_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Docker service DNS 'postgres' maps to 'localhost' when unresolvable on host OS."""
    monkeypatch.setattr("voxguard.core.db.Path.exists", lambda self: False)

    def _fail_dns(*_args: object, **_kwargs: object) -> list[object]:
        raise OSError("Name or service not known")

    monkeypatch.setattr("voxguard.core.db.socket.getaddrinfo", _fail_dns)
    url = parse_database_url("postgresql+psycopg://voxguard_admin:secret@postgres:5432/voxguard")
    adapted = adapt_docker_host_for_client(url)
    assert adapted.host == "localhost"

    # Explicit non-docker host remains unchanged
    remote = parse_database_url("postgresql+psycopg://voxguard_admin:secret@10.0.0.5:5432/voxguard")
    assert adapt_docker_host_for_client(remote).host == "10.0.0.5"


def test_missing_credentials_fail_without_hardcoded_fallback() -> None:
    """Test URL resolution must fail explicitly rather than using hardcoded passwords."""
    with pytest.raises(RuntimeError) as exc_mig:
        resolve_database_urls(env={}, dotenv={})
    assert "Missing PostgreSQL admin/migration credentials" in str(exc_mig.value)
    assert "voxguard_admin_dev" not in str(exc_mig.value)

    with pytest.raises(RuntimeError) as exc_app:
        resolve_database_urls(
            env={},
            dotenv={
                "POSTGRES_USER": "voxguard_admin",
                "POSTGRES_PASSWORD": "SecretAdminPassword-1!",
            },
        )
    assert "Missing PostgreSQL runtime credentials" in str(exc_app.value)
    assert "voxguard_app_dev" not in str(exc_app.value)
    assert "SecretAdminPassword-1!" not in str(exc_app.value)


def test_credential_mismatch_detected_with_sanitized_message() -> None:
    """Mismatched POSTGRES_PASSWORD / URL passwords must fail cleanly without secret leaks."""
    admin_pw = "Admin-Secret-One-@%123"
    other_pw = "Admin-Secret-Two-@%456"
    app_pw = "App-Secret-Key-@%789"
    other_app_pw = "App-Wrong-Key-@%000"

    encoded_other = quote(other_pw, safe="")
    encoded_app = quote(app_pw, safe="")
    encoded_other_app = quote(other_app_pw, safe="")

    # 1. Admin password mismatch between POSTGRES_PASSWORD and DATABASE_MIGRATION_URL
    with pytest.raises(RuntimeError) as exc_admin:
        resolve_database_urls(
            env={},
            dotenv={
                "POSTGRES_USER": "voxguard_admin",
                "POSTGRES_PASSWORD": admin_pw,
                "DATABASE_MIGRATION_URL": (
                    f"postgresql+psycopg://voxguard_admin:{encoded_other}@postgres:5432/voxguard"
                ),
                "VOXGUARD_APP_DB_USER": "voxguard_app",
                "VOXGUARD_APP_DB_PASSWORD": app_pw,
                "DATABASE_SYNC_URL": (
                    f"postgresql+psycopg://voxguard_app:{encoded_app}@postgres:5432/voxguard"
                ),
            },
        )
    msg_admin = str(exc_admin.value)
    assert "POSTGRES_PASSWORD does not match" in msg_admin
    assert admin_pw not in msg_admin
    assert other_pw not in msg_admin
    assert "***" in msg_admin

    # 2. App password mismatch between VOXGUARD_APP_DB_PASSWORD and DATABASE_SYNC_URL
    encoded_admin = quote(admin_pw, safe="")
    with pytest.raises(RuntimeError) as exc_app:
        resolve_database_urls(
            env={},
            dotenv={
                "POSTGRES_USER": "voxguard_admin",
                "POSTGRES_PASSWORD": admin_pw,
                "DATABASE_MIGRATION_URL": (
                    f"postgresql+psycopg://voxguard_admin:{encoded_admin}@postgres:5432/voxguard"
                ),
                "VOXGUARD_APP_DB_USER": "voxguard_app",
                "VOXGUARD_APP_DB_PASSWORD": app_pw,
                "DATABASE_SYNC_URL": (
                    f"postgresql+psycopg://voxguard_app:{encoded_other_app}@postgres:5432/voxguard"
                ),
            },
        )
    msg_app = str(exc_app.value)
    assert "VOXGUARD_APP_DB_PASSWORD does not match" in msg_app
    assert app_pw not in msg_app
    assert other_app_pw not in msg_app
    assert "***" in msg_app

    # 3. Runtime URL attempting to use admin credentials is rejected
    with pytest.raises(RuntimeError) as exc_role:
        resolve_database_urls(
            env={},
            dotenv={
                "POSTGRES_USER": "voxguard_admin",
                "POSTGRES_PASSWORD": admin_pw,
                "DATABASE_MIGRATION_URL": (
                    f"postgresql+psycopg://voxguard_admin:{encoded_admin}@postgres:5432/voxguard"
                ),
                "DATABASE_SYNC_URL": (
                    f"postgresql+psycopg://voxguard_admin:{encoded_admin}@postgres:5432/voxguard"
                ),
            },
        )
    msg_role = str(exc_role.value)
    assert "must use non-privileged app role" in msg_role
    assert admin_pw not in msg_role
