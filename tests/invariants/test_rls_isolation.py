"""Invariant tests verifying PostgreSQL FORCE ROW LEVEL SECURITY under voxguard_app."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.db import set_tenant_context_sync, tenant_sync_session
from voxguard.core.ids import uuid7
from voxguard.db.models import TENANT_SCOPED_TABLES, Agent, Policy, Tenant

REPO_ROOT = Path(__file__).resolve().parents[2]


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


@pytest.fixture()
def rls_db(admin_engine: Engine) -> Engine:
    """Ensure schema and RLS policies are freshly migrated."""
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.attributes["sqlalchemy_url"] = admin_engine.url
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    return admin_engine


def test_app_role_is_non_superuser_without_bypassrls(
    rls_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Application must connect as a non-superuser role without BYPASSRLS."""
    with app_session_factory() as s:
        row = s.execute(
            text(
                "SELECT current_user, rolsuper, rolbypassrls "
                "FROM pg_roles WHERE rolname = current_user"
            )
        ).one()
        role_name, is_super, has_bypassrls = row
        assert role_name == "voxguard_app"
        assert is_super is False
        assert has_bypassrls is False


def test_all_tenant_tables_have_force_rls_enabled(rls_db: Engine) -> None:
    """Every tenant-scoped table must have both relrowsecurity and relforcerowsecurity enabled."""
    with rls_db.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT relname, relrowsecurity, relforcerowsecurity "
                "FROM pg_class WHERE relname = ANY(:tables)"
            ),
            {"tables": list(TENANT_SCOPED_TABLES)},
        ).all()
    found = {r[0]: (r[1], r[2]) for r in rows}
    assert set(found.keys()) == set(TENANT_SCOPED_TABLES)
    for table, (rls_enabled, rls_forced) in found.items():
        assert rls_enabled is True, f"RLS not enabled on {table}"
        assert rls_forced is True, f"FORCE RLS not enabled on {table}"


def test_cross_tenant_read_and_write_isolation(
    rls_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Verify Tenant A cannot read or write Tenant B rows under voxguard_app."""
    t_a = uuid7()
    t_b = uuid7()

    with app_session_factory() as s, s.begin():
        s.add_all(
            [
                Tenant(
                    id=t_a,
                    slug="alpha",
                    name="Alpha",
                    status="ACTIVE",
                    api_key_hash=_sha256("a"),
                ),
                Tenant(
                    id=t_b,
                    slug="beta",
                    name="Beta",
                    status="ACTIVE",
                    api_key_hash=_sha256("b"),
                ),
            ]
        )

    with tenant_sync_session(app_session_factory, t_a) as s:
        s.add(
            Agent(
                id=uuid7(),
                tenant_id=t_a,
                external_agent_id="alpha-bot",
                name="Alpha Bot",
                environment="PROD",
            )
        )

    with tenant_sync_session(app_session_factory, t_b) as s:
        s.add(
            Agent(
                id=uuid7(),
                tenant_id=t_b,
                external_agent_id="beta-bot",
                name="Beta Bot",
                environment="PROD",
            )
        )

    # 1) Unset app.current_tenant_id fails closed -> returns 0 rows
    with app_session_factory() as s, s.begin():
        agents_unset = s.scalars(select(Agent)).all()
        assert agents_unset == []

    # 2) Tenant A sees only Alpha's agent, never Beta's
    with tenant_sync_session(app_session_factory, t_a) as s:
        agents_a = s.scalars(select(Agent)).all()
        assert len(agents_a) == 1
        assert agents_a[0].tenant_id == t_a
        assert agents_a[0].external_agent_id == "alpha-bot"

        # 3) Cross-tenant write attempt (Tenant A context inserting tenant_id=t_b) blocked by RLS
        with pytest.raises(ProgrammingError):
            s.add(
                Policy(
                    id=uuid7(),
                    tenant_id=t_b,
                    policy_key="forged-policy",
                    name="Forged",
                )
            )
            s.flush()


def test_transaction_scoped_context_resets_across_pooled_connection_reuse(
    rls_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Connection pool reuse (pool_size=1) must never leak Tenant A's context to next tx."""
    t_a = uuid7()
    t_b = uuid7()

    with app_session_factory() as s, s.begin():
        s.add_all(
            [
                Tenant(
                    id=t_a,
                    slug="pool-a",
                    name="Pool A",
                    status="ACTIVE",
                    api_key_hash=_sha256("pa"),
                ),
                Tenant(
                    id=t_b,
                    slug="pool-b",
                    name="Pool B",
                    status="ACTIVE",
                    api_key_hash=_sha256("pb"),
                ),
            ]
        )

    # Transaction 1 sets Tenant A via SET LOCAL semantics and inserts an agent
    with app_session_factory() as s1, s1.begin():
        set_tenant_context_sync(s1, t_a)
        backend_pid_1 = s1.execute(text("SELECT pg_backend_pid()")).scalar_one()
        s1.add(
            Agent(
                id=uuid7(),
                tenant_id=t_a,
                external_agent_id="pool-a-bot",
                name="Pool A Bot",
                environment="PROD",
            )
        )

    # Transaction 2 reuses the exact same physical PostgreSQL backend without setting context
    with app_session_factory() as s2, s2.begin():
        backend_pid_2 = s2.execute(text("SELECT pg_backend_pid()")).scalar_one()
        assert backend_pid_2 == backend_pid_1
        setting = s2.execute(
            text("SELECT current_setting('app.current_tenant_id', true)")
        ).scalar_one()
        assert setting in ("", None)
        assert s2.scalars(select(Agent)).all() == []

    # Transaction 3 binds Tenant B on the same pooled connection
    with tenant_sync_session(app_session_factory, t_b) as s3:
        backend_pid_3 = s3.execute(text("SELECT pg_backend_pid()")).scalar_one()
        assert backend_pid_3 == backend_pid_1
        assert s3.scalars(select(Agent)).all() == []
